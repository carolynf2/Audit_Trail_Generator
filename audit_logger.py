import sqlite3
import json
import uuid
import hashlib
from datetime import datetime
from typing import Dict, Any, Optional, List
import inspect

class AuditLogger:
    def __init__(self, db_path="audit_trail.db"):
        self.db_path = db_path
        self.current_session = None
        self.current_user = None
        self.batch_id = None
        
    def set_session_context(self, user_id: int, user_name: str, user_role: str, 
                           session_id: str, ip_address: str, user_agent: str = None):
        """Set the current session context for audit logging"""
        self.current_session = {
            'user_id': user_id,
            'user_name': user_name,
            'user_role': user_role,
            'session_id': session_id,
            'ip_address': ip_address,
            'user_agent': user_agent or 'Unknown'
        }
        self.current_user = user_id
    
    def start_batch(self, batch_description: str = None) -> str:
        """Start a batch operation for grouping related audit entries"""
        self.batch_id = f"BATCH-{uuid.uuid4().hex[:12].upper()}"
        
        # Log batch start event
        self.log_system_event(
            event_type='BATCH_START',
            event_category='BATCH_OPERATION',
            description=f"Started batch operation: {batch_description or 'Unnamed batch'}",
            event_data={'batch_id': self.batch_id, 'description': batch_description}
        )
        
        return self.batch_id
    
    def end_batch(self, summary: str = None):
        """End the current batch operation"""
        if self.batch_id:
            # Log batch end event
            self.log_system_event(
                event_type='BATCH_END',
                event_category='BATCH_OPERATION',
                description=f"Ended batch operation: {summary or 'Batch completed'}",
                event_data={'batch_id': self.batch_id, 'summary': summary}
            )
            
            self.batch_id = None
    
    def log_transaction(self, operation_type: str, entity_type: str, entity_id: str,
                       operation_details: str, old_values: Dict = None, 
                       new_values: Dict = None, change_summary: str = None,
                       risk_level: str = 'low', compliance_flags: List[str] = None,
                       source_system: str = 'UNKNOWN') -> str:
        """
        Log a financial transaction or entity change with full audit trail
        
        Args:
            operation_type: CREATE, UPDATE, DELETE, READ, APPROVE, etc.
            entity_type: Type of entity (transaction, account, user, etc.)
            entity_id: Unique identifier for the entity
            operation_details: Detailed description of the operation
            old_values: Previous values (for updates)
            new_values: New values (for creates/updates)
            change_summary: Human-readable summary of changes
            risk_level: low, medium, high, critical
            compliance_flags: List of compliance flags/alerts
            source_system: System that initiated the change
        """
        
        if not self.current_session:
            raise ValueError("Session context must be set before logging transactions")
        
        audit_id = str(uuid.uuid4())
        timestamp = datetime.now()
        
        # Calculate data hash for integrity
        data_for_hash = {
            'entity_type': entity_type,
            'entity_id': entity_id,
            'operation_type': operation_type,
            'old_values': old_values,
            'new_values': new_values,
            'timestamp': timestamp.isoformat()
        }
        data_hash = hashlib.sha256(json.dumps(data_for_hash, default=str, sort_keys=True).encode()).hexdigest()
        
        # Determine verification status based on risk level
        verification_status = 'auto_verified' if risk_level == 'low' else 'pending_verification'
        
        audit_entry = {
            'audit_id': audit_id,
            'entity_type': entity_type,
            'entity_id': entity_id,
            'operation_type': operation_type,
            'operation_details': operation_details,
            'old_values': json.dumps(old_values, default=str) if old_values else None,
            'new_values': json.dumps(new_values, default=str) if new_values else None,
            'change_summary': change_summary or f"{operation_type} operation on {entity_type}",
            'user_id': self.current_session['user_id'],
            'user_name': self.current_session['user_name'],
            'user_role': self.current_session['user_role'],
            'session_id': self.current_session['session_id'],
            'ip_address': self.current_session['ip_address'],
            'user_agent': self.current_session['user_agent'],
            'timestamp': timestamp,
            'batch_id': self.batch_id,
            'source_system': source_system,
            'compliance_flags': json.dumps(compliance_flags) if compliance_flags else None,
            'risk_level': risk_level,
            'data_hash': data_hash,
            'verification_status': verification_status
        }
        
        # Insert into database
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO audit_log (
                audit_id, entity_type, entity_id, operation_type, operation_details,
                old_values, new_values, change_summary, user_id, user_name, user_role,
                session_id, ip_address, user_agent, timestamp, batch_id, source_system,
                compliance_flags, risk_level, data_hash, verification_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            audit_entry['audit_id'], audit_entry['entity_type'], audit_entry['entity_id'],
            audit_entry['operation_type'], audit_entry['operation_details'],
            audit_entry['old_values'], audit_entry['new_values'], audit_entry['change_summary'],
            audit_entry['user_id'], audit_entry['user_name'], audit_entry['user_role'],
            audit_entry['session_id'], audit_entry['ip_address'], audit_entry['user_agent'],
            audit_entry['timestamp'], audit_entry['batch_id'], audit_entry['source_system'],
            audit_entry['compliance_flags'], audit_entry['risk_level'], audit_entry['data_hash'],
            audit_entry['verification_status']
        ))
        
        conn.commit()
        conn.close()
        
        return audit_id
    
    def log_data_access(self, entity_type: str, entity_ids: List[str], 
                       access_type: str = 'READ', query_details: str = None,
                       records_returned: int = None):
        """Log data access events for compliance and security"""
        
        access_details = {
            'entity_type': entity_type,
            'entity_count': len(entity_ids),
            'access_type': access_type,
            'query_details': query_details,
            'records_returned': records_returned,
            'entity_sample': entity_ids[:5] if len(entity_ids) > 5 else entity_ids  # First 5 for large datasets
        }
        
        return self.log_transaction(
            operation_type='DATA_ACCESS',
            entity_type=f"{entity_type}_data",
            entity_id=f"ACCESS-{uuid.uuid4().hex[:8]}",
            operation_details=f"Accessed {len(entity_ids)} {entity_type} records",
            new_values=access_details,
            risk_level='low',
            source_system='REPORTING_SYSTEM'
        )
    
    def log_approval_workflow(self, entity_type: str, entity_id: str, 
                             workflow_step: int, approval_status: str,
                             approver_id: int, approver_name: str, approver_role: str,
                             comments: str = None, amount_limit: float = None):
        """Log approval workflow steps"""
        
        approval_details = {
            'workflow_step': workflow_step,
            'approval_status': approval_status,
            'approver_id': approver_id,
            'approver_name': approver_name,
            'approver_role': approver_role,
            'comments': comments,
            'amount_limit': amount_limit
        }
        
        risk_level = 'high' if approval_status == 'rejected' else 'medium'
        
        return self.log_transaction(
            operation_type='APPROVAL_WORKFLOW',
            entity_type=entity_type,
            entity_id=entity_id,
            operation_details=f"Workflow step {workflow_step}: {approval_status}",
            new_values=approval_details,
            change_summary=f"Approval {approval_status} by {approver_name}",
            risk_level=risk_level,
            source_system='WORKFLOW_SYSTEM'
        )
    
    def log_system_event(self, event_type: str, event_category: str,
                        description: str, event_data: Dict = None,
                        severity_level: str = 'info', affected_entities: str = None):
        """Log system-level events"""
        
        event_id = f"EVT-{uuid.uuid4().hex[:12].upper()}"
        
        event_entry = {
            'event_id': event_id,
            'event_type': event_type,
            'event_category': event_category,
            'severity_level': severity_level,
            'event_description': description,
            'event_data': json.dumps(event_data, default=str) if event_data else None,
            'source_system': 'AUDIT_SYSTEM',
            'affected_entities': affected_entities,
            'user_id': self.current_user,
            'timestamp': datetime.now()
        }
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO system_events (
                event_id, event_type, event_category, severity_level,
                event_description, event_data, source_system, affected_entities,
                user_id, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            event_entry['event_id'], event_entry['event_type'], event_entry['event_category'],
            event_entry['severity_level'], event_entry['event_description'], event_entry['event_data'],
            event_entry['source_system'], event_entry['affected_entities'],
            event_entry['user_id'], event_entry['timestamp']
        ))
        
        conn.commit()
        conn.close()
        
        return event_id
    
    def log_compliance_check(self, entity_type: str, entity_id: str,
                           rule_name: str, rule_description: str,
                           check_result: str, violation_details: str = None,
                           severity_level: str = 'medium', 
                           remediation_required: bool = False):
        """Log compliance check results"""
        
        check_id = f"CHK-{uuid.uuid4().hex[:12].upper()}"
        
        compliance_entry = {
            'check_id': check_id,
            'entity_type': entity_type,
            'entity_id': entity_id,
            'rule_name': rule_name,
            'rule_description': rule_description,
            'check_result': check_result,
            'violation_details': violation_details,
            'severity_level': severity_level,
            'check_date': datetime.now(),
            'checked_by': 'AUTOMATED_COMPLIANCE_SYSTEM',
            'remediation_required': 1 if remediation_required else 0,
            'remediation_notes': violation_details if remediation_required else None
        }
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO compliance_checks (
                check_id, entity_type, entity_id, rule_name, rule_description,
                check_result, violation_details, severity_level, check_date,
                checked_by, remediation_required, remediation_notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            compliance_entry['check_id'], compliance_entry['entity_type'], compliance_entry['entity_id'],
            compliance_entry['rule_name'], compliance_entry['rule_description'],
            compliance_entry['check_result'], compliance_entry['violation_details'],
            compliance_entry['severity_level'], compliance_entry['check_date'],
            compliance_entry['checked_by'], compliance_entry['remediation_required'],
            compliance_entry['remediation_notes']
        ))
        
        conn.commit()
        conn.close()
        
        return check_id
    
    def verify_audit_integrity(self, audit_id: str) -> bool:
        """Verify the integrity of an audit log entry"""
        conn = sqlite3.connect(self.db_path)
        
        query = """
            SELECT entity_type, entity_id, operation_type, old_values, 
                   new_values, timestamp, data_hash
            FROM audit_log 
            WHERE audit_id = ?
        """
        
        result = conn.execute(query, (audit_id,)).fetchone()
        conn.close()
        
        if not result:
            return False
        
        # Recalculate hash
        data_for_hash = {
            'entity_type': result[0],
            'entity_id': result[1],
            'operation_type': result[2],
            'old_values': json.loads(result[3]) if result[3] else None,
            'new_values': json.loads(result[4]) if result[4] else None,
            'timestamp': result[5]
        }
        
        calculated_hash = hashlib.sha256(
            json.dumps(data_for_hash, default=str, sort_keys=True).encode()
        ).hexdigest()
        
        return calculated_hash == result[6]
    
    def create_audit_checkpoint(self, checkpoint_name: str) -> str:
        """Create an audit checkpoint for data integrity verification"""
        conn = sqlite3.connect(self.db_path)
        
        # Count total audit entries
        count_query = "SELECT COUNT(*) FROM audit_log"
        total_entries = conn.execute(count_query).fetchone()[0]
        
        # Calculate checksum of all audit IDs
        ids_query = "SELECT audit_id FROM audit_log ORDER BY timestamp"
        audit_ids = [row[0] for row in conn.execute(ids_query).fetchall()]
        
        checkpoint_hash = hashlib.sha256(
            ''.join(audit_ids).encode()
        ).hexdigest()
        
        checkpoint_id = f"CKPT-{uuid.uuid4().hex[:12].upper()}"
        
        checkpoint_data = {
            'checkpoint_id': checkpoint_id,
            'checkpoint_name': checkpoint_name,
            'total_entries': total_entries,
            'checkpoint_hash': checkpoint_hash,
            'created_at': datetime.now().isoformat(),
            'created_by': self.current_user
        }
        
        # Log the checkpoint creation
        self.log_system_event(
            event_type='AUDIT_CHECKPOINT',
            event_category='DATA_INTEGRITY',
            description=f"Created audit checkpoint: {checkpoint_name}",
            event_data=checkpoint_data,
            severity_level='info'
        )
        
        conn.close()
        return checkpoint_id


class AuditableTransaction:
    """Context manager for auditable transactions"""
    
    def __init__(self, audit_logger: AuditLogger, entity_type: str, 
                 operation_type: str, entity_id: str = None):
        self.audit_logger = audit_logger
        self.entity_type = entity_type
        self.operation_type = operation_type
        self.entity_id = entity_id or f"{entity_type}-{uuid.uuid4().hex[:8]}"
        self.old_values = None
        self.new_values = None
        self.changes = []
        self.compliance_flags = []
        self.risk_level = 'low'
        
    def __enter__(self):
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is None:  # No exception occurred
            # Log the transaction
            change_summary = "; ".join(self.changes) if self.changes else f"{self.operation_type} operation completed"
            
            self.audit_logger.log_transaction(
                operation_type=self.operation_type,
                entity_type=self.entity_type,
                entity_id=self.entity_id,
                operation_details=f"Transaction completed: {change_summary}",
                old_values=self.old_values,
                new_values=self.new_values,
                change_summary=change_summary,
                risk_level=self.risk_level,
                compliance_flags=self.compliance_flags,
                source_system='APPLICATION'
            )
        else:
            # Log the failed transaction
            self.audit_logger.log_transaction(
                operation_type=f"{self.operation_type}_FAILED",
                entity_type=self.entity_type,
                entity_id=self.entity_id,
                operation_details=f"Transaction failed: {str(exc_val)}",
                old_values=self.old_values,
                new_values=self.new_values,
                risk_level='high',
                source_system='APPLICATION'
            )
    
    def set_old_values(self, values: Dict):
        """Set the old values for comparison"""
        self.old_values = values
    
    def set_new_values(self, values: Dict):
        """Set the new values"""
        self.new_values = values
    
    def add_change(self, description: str):
        """Add a change description"""
        self.changes.append(description)
    
    def add_compliance_flag(self, flag: str):
        """Add a compliance flag"""
        self.compliance_flags.append(flag)
    
    def set_risk_level(self, level: str):
        """Set the risk level (low, medium, high, critical)"""
        self.risk_level = level


def audit_decorator(entity_type: str, operation_type: str = None):
    """Decorator to automatically audit function calls"""
    def decorator(func):
        def wrapper(*args, **kwargs):
            # Get the audit logger from the first argument (assumes it's a method)
            if hasattr(args[0], 'audit_logger'):
                audit_logger = args[0].audit_logger
                
                # Determine operation type from function name if not provided
                op_type = operation_type or func.__name__.upper()
                
                # Generate entity ID
                entity_id = f"{entity_type}-{uuid.uuid4().hex[:8]}"
                
                # Get function signature for logging
                sig = inspect.signature(func)
                bound_args = sig.bind(*args, **kwargs)
                bound_args.apply_defaults()
                
                function_args = dict(bound_args.arguments)
                
                try:
                    # Execute the function
                    result = func(*args, **kwargs)
                    
                    # Log successful execution
                    audit_logger.log_transaction(
                        operation_type=op_type,
                        entity_type=entity_type,
                        entity_id=entity_id,
                        operation_details=f"Function {func.__name__} executed successfully",
                        new_values={
                            'function_name': func.__name__,
                            'arguments': function_args,
                            'result_type': type(result).__name__
                        },
                        risk_level='low',
                        source_system='APPLICATION'
                    )
                    
                    return result
                    
                except Exception as e:
                    # Log failed execution
                    audit_logger.log_transaction(
                        operation_type=f"{op_type}_FAILED",
                        entity_type=entity_type,
                        entity_id=entity_id,
                        operation_details=f"Function {func.__name__} failed: {str(e)}",
                        new_values={
                            'function_name': func.__name__,
                            'arguments': function_args,
                            'error': str(e)
                        },
                        risk_level='high',
                        source_system='APPLICATION'
                    )
                    raise
            else:
                # No audit logger available, execute normally
                return func(*args, **kwargs)
        
        return wrapper
    return decorator