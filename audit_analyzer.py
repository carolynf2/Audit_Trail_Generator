import pandas as pd
import numpy as np
import sqlite3
import json
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional, Tuple
from collections import defaultdict

try:
    import networkx as nx
    HAS_NETWORKX = True
except ImportError:
    HAS_NETWORKX = False

class AuditTrailAnalyzer:
    def __init__(self, db_path="audit_trail.db"):
        self.db_path = db_path
    
    def get_entity_audit_trail(self, entity_type: str, entity_id: str, 
                              include_related: bool = True) -> Dict[str, Any]:
        """
        Get complete audit trail for a specific entity with drill-down capabilities
        
        Args:
            entity_type: Type of entity to analyze
            entity_id: Specific entity identifier
            include_related: Whether to include related entity changes
        """
        conn = sqlite3.connect(self.db_path)
        
        # Main audit trail for the entity
        main_query = """
            SELECT * FROM audit_log 
            WHERE entity_type = ? AND entity_id = ?
            ORDER BY timestamp ASC
        """
        
        main_trail = pd.read_sql_query(main_query, conn, params=[entity_type, entity_id])
        
        result = {
            'entity_type': entity_type,
            'entity_id': entity_id,
            'main_trail': main_trail.to_dict('records'),
            'trail_summary': self._summarize_trail(main_trail),
            'timeline': self._create_timeline(main_trail)
        }
        
        if include_related:
            # Find related entities through data lineage
            related_entities = self._find_related_entities(conn, entity_type, entity_id)
            result['related_entities'] = related_entities
            
            # Get audit trails for related entities
            related_trails = {}
            for rel_entity in related_entities:
                rel_query = """
                    SELECT * FROM audit_log 
                    WHERE entity_type = ? AND entity_id = ?
                    ORDER BY timestamp ASC
                """
                rel_trail = pd.read_sql_query(rel_query, conn, 
                                           params=[rel_entity['entity_type'], rel_entity['entity_id']])
                
                if not rel_trail.empty:
                    related_trails[f"{rel_entity['entity_type']}:{rel_entity['entity_id']}"] = {
                        'trail': rel_trail.to_dict('records'),
                        'summary': self._summarize_trail(rel_trail)
                    }
            
            result['related_trails'] = related_trails
        
        # Get compliance checks for this entity
        compliance_query = """
            SELECT * FROM compliance_checks 
            WHERE entity_type = ? AND entity_id = ?
            ORDER BY check_date DESC
        """
        compliance_checks = pd.read_sql_query(compliance_query, conn, params=[entity_type, entity_id])
        result['compliance_checks'] = compliance_checks.to_dict('records')
        
        # Get workflow approvals if applicable
        approval_query = """
            SELECT * FROM workflow_approvals 
            WHERE entity_type = ? AND entity_id = ?
            ORDER BY created_at DESC
        """
        approvals = pd.read_sql_query(approval_query, conn, params=[entity_type, entity_id])
        result['approvals'] = approvals.to_dict('records')
        
        conn.close()
        return result
    
    def analyze_user_activity(self, user_id: int, start_date: datetime = None, 
                             end_date: datetime = None) -> Dict[str, Any]:
        """Analyze all activities performed by a specific user"""
        conn = sqlite3.connect(self.db_path)
        
        if not start_date:
            start_date = datetime.now() - timedelta(days=30)
        if not end_date:
            end_date = datetime.now()
        
        # Get user information
        user_query = "SELECT * FROM users WHERE id = ?"
        user_info = pd.read_sql_query(user_query, conn, params=[user_id])
        
        if user_info.empty:
            conn.close()
            return {'error': 'User not found'}
        
        # Get audit trail for user
        audit_query = """
            SELECT * FROM audit_log 
            WHERE user_id = ? AND timestamp BETWEEN ? AND ?
            ORDER BY timestamp DESC
        """
        user_audit = pd.read_sql_query(audit_query, conn, 
                                     params=[user_id, start_date, end_date])
        
        # Get user sessions
        session_query = """
            SELECT * FROM user_sessions 
            WHERE user_id = ? AND login_time BETWEEN ? AND ?
            ORDER BY login_time DESC
        """
        user_sessions = pd.read_sql_query(session_query, conn, 
                                        params=[user_id, start_date, end_date])
        
        # Analyze activity patterns
        activity_analysis = self._analyze_activity_patterns(user_audit)
        
        # Risk assessment
        risk_assessment = self._assess_user_risk(user_audit, user_sessions)
        
        result = {
            'user_info': user_info.to_dict('records')[0],
            'analysis_period': {
                'start_date': start_date.isoformat(),
                'end_date': end_date.isoformat()
            },
            'audit_entries': user_audit.to_dict('records'),
            'sessions': user_sessions.to_dict('records'),
            'activity_analysis': activity_analysis,
            'risk_assessment': risk_assessment,
            'activity_summary': {
                'total_actions': len(user_audit),
                'unique_sessions': len(user_sessions),
                'entities_modified': user_audit['entity_id'].nunique() if not user_audit.empty else 0,
                'high_risk_actions': len(user_audit[user_audit['risk_level'] == 'high']) if not user_audit.empty else 0
            }
        }
        
        conn.close()
        return result
    
    def detect_anomalies(self, entity_type: str = None, lookback_days: int = 30) -> Dict[str, Any]:
        """Detect anomalous patterns in audit trails"""
        conn = sqlite3.connect(self.db_path)
        
        cutoff_date = datetime.now() - timedelta(days=lookback_days)
        
        # Base query for recent audit entries
        base_query = """
            SELECT * FROM audit_log 
            WHERE timestamp >= ?
        """
        params = [cutoff_date]
        
        if entity_type:
            base_query += " AND entity_type = ?"
            params.append(entity_type)
        
        audit_data = pd.read_sql_query(base_query, conn, params=params)
        
        anomalies = {
            'analysis_period': {
                'start_date': cutoff_date.isoformat(),
                'end_date': datetime.now().isoformat(),
                'days_analyzed': lookback_days
            },
            'detected_anomalies': []
        }
        
        if audit_data.empty:
            conn.close()
            return anomalies
        
        # Detect unusual activity patterns
        
        # 1. Off-hours activity
        off_hours_anomalies = self._detect_off_hours_activity(audit_data)
        anomalies['detected_anomalies'].extend(off_hours_anomalies)
        
        # 2. Unusual volume of changes
        volume_anomalies = self._detect_volume_anomalies(audit_data)
        anomalies['detected_anomalies'].extend(volume_anomalies)
        
        # 3. Suspicious user behavior
        user_anomalies = self._detect_user_anomalies(audit_data)
        anomalies['detected_anomalies'].extend(user_anomalies)
        
        # 4. Data integrity issues
        integrity_anomalies = self._detect_integrity_anomalies(conn, audit_data)
        anomalies['detected_anomalies'].extend(integrity_anomalies)
        
        # 5. Compliance violations
        compliance_anomalies = self._detect_compliance_anomalies(conn, audit_data)
        anomalies['detected_anomalies'].extend(compliance_anomalies)
        
        # Summary statistics
        anomalies['summary'] = {
            'total_anomalies': len(anomalies['detected_anomalies']),
            'high_priority': len([a for a in anomalies['detected_anomalies'] if a['severity'] == 'high']),
            'medium_priority': len([a for a in anomalies['detected_anomalies'] if a['severity'] == 'medium']),
            'low_priority': len([a for a in anomalies['detected_anomalies'] if a['severity'] == 'low'])
        }
        
        conn.close()
        return anomalies
    
    def generate_compliance_report(self, start_date: datetime = None, 
                                 end_date: datetime = None) -> Dict[str, Any]:
        """Generate comprehensive compliance report"""
        conn = sqlite3.connect(self.db_path)
        
        if not start_date:
            start_date = datetime.now() - timedelta(days=30)
        if not end_date:
            end_date = datetime.now()
        
        # Get all compliance checks in period
        compliance_query = """
            SELECT * FROM compliance_checks 
            WHERE check_date BETWEEN ? AND ?
            ORDER BY check_date DESC
        """
        compliance_data = pd.read_sql_query(compliance_query, conn, 
                                          params=[start_date, end_date])
        
        # Analyze compliance by rule
        compliance_by_rule = {}
        if not compliance_data.empty:
            rule_summary = compliance_data.groupby('rule_name').agg({
                'check_result': ['count', lambda x: (x == 'PASS').sum(), lambda x: (x == 'FAIL').sum()],
                'severity_level': 'first'
            }).round(2)
            
            rule_summary.columns = ['total_checks', 'passed', 'failed', 'severity']
            rule_summary['pass_rate'] = (rule_summary['passed'] / rule_summary['total_checks'] * 100).round(2)
            
            compliance_by_rule = rule_summary.to_dict('index')
        
        # Get failed compliance checks requiring attention
        failed_checks = compliance_data[compliance_data['check_result'] == 'FAIL'] if not compliance_data.empty else pd.DataFrame()
        
        # Analyze compliance trends
        trends = self._analyze_compliance_trends(compliance_data, start_date, end_date)
        
        # Get related audit entries for failed compliance
        related_audits = []
        if not failed_checks.empty:
            for _, check in failed_checks.iterrows():
                audit_query = """
                    SELECT * FROM audit_log 
                    WHERE entity_type = ? AND entity_id = ? 
                    AND timestamp BETWEEN ? AND ?
                """
                related_audit = pd.read_sql_query(audit_query, conn, 
                                                params=[check['entity_type'], check['entity_id'], 
                                                       start_date, end_date])
                
                if not related_audit.empty:
                    related_audits.extend(related_audit.to_dict('records'))
        
        report = {
            'report_period': {
                'start_date': start_date.isoformat(),
                'end_date': end_date.isoformat()
            },
            'summary': {
                'total_checks': len(compliance_data),
                'passed_checks': len(compliance_data[compliance_data['check_result'] == 'PASS']) if not compliance_data.empty else 0,
                'failed_checks': len(failed_checks),
                'overall_compliance_rate': (len(compliance_data[compliance_data['check_result'] == 'PASS']) / len(compliance_data) * 100) if not compliance_data.empty else 0
            },
            'compliance_by_rule': compliance_by_rule,
            'failed_checks': failed_checks.to_dict('records'),
            'trends': trends,
            'related_audit_entries': related_audits,
            'recommendations': self._generate_compliance_recommendations(failed_checks, compliance_by_rule)
        }
        
        conn.close()
        return report
    
    def trace_data_lineage(self, entity_type: str, entity_id: str, 
                          max_depth: int = 5) -> Dict[str, Any]:
        """Trace the complete data lineage for an entity"""
        conn = sqlite3.connect(self.db_path)
        
        # Build lineage graph
        lineage_graph = self._build_lineage_graph(conn, entity_type, entity_id, max_depth)
        
        # Find all paths from source to target
        paths = self._find_lineage_paths(lineage_graph, f"{entity_type}:{entity_id}")
        
        # Get transformation details
        transformations = self._get_transformation_details(conn, lineage_graph)
        
        result = {
            'root_entity': {
                'entity_type': entity_type,
                'entity_id': entity_id
            },
            'lineage_graph': {
                'nodes': list(lineage_graph.nodes()),
                'edges': list(lineage_graph.edges(data=True))
            },
            'lineage_paths': paths,
            'transformations': transformations,
            'impact_analysis': self._analyze_lineage_impact(lineage_graph, f"{entity_type}:{entity_id}")
        }
        
        conn.close()
        return result
    
    def investigate_transaction_chain(self, transaction_id: str) -> Dict[str, Any]:
        """Investigate complete chain of events for a transaction"""
        conn = sqlite3.connect(self.db_path)
        
        # Get the main transaction
        transaction_query = """
            SELECT * FROM financial_transactions 
            WHERE transaction_id = ?
        """
        transaction = pd.read_sql_query(transaction_query, conn, params=[transaction_id])
        
        if transaction.empty:
            conn.close()
            return {'error': 'Transaction not found'}
        
        # Get all audit entries for this transaction
        audit_query = """
            SELECT * FROM audit_log 
            WHERE entity_id = ? OR operation_details LIKE ?
            ORDER BY timestamp ASC
        """
        audit_trail = pd.read_sql_query(audit_query, conn, 
                                      params=[transaction_id, f'%{transaction_id}%'])
        
        # Get journal entries
        journal_query = """
            SELECT je.*, a.account_name, a.account_type 
            FROM journal_entries je
            JOIN accounts a ON je.account_id = a.id
            WHERE je.transaction_id = ?
        """
        journal_entries = pd.read_sql_query(journal_query, conn, params=[transaction_id])
        
        # Get approvals
        approval_query = """
            SELECT wa.*, u.full_name as approver_name
            FROM workflow_approvals wa
            JOIN users u ON wa.approver_id = u.id
            WHERE wa.entity_id = ?
        """
        approvals = pd.read_sql_query(approval_query, conn, params=[transaction_id])
        
        # Get compliance checks
        compliance_query = """
            SELECT * FROM compliance_checks 
            WHERE entity_id = ?
        """
        compliance = pd.read_sql_query(compliance_query, conn, params=[transaction_id])
        
        # Analyze the transaction chain
        chain_analysis = self._analyze_transaction_chain(audit_trail, journal_entries, approvals)
        
        result = {
            'transaction': transaction.to_dict('records')[0],
            'audit_trail': audit_trail.to_dict('records'),
            'journal_entries': journal_entries.to_dict('records'),
            'approvals': approvals.to_dict('records'),
            'compliance_checks': compliance.to_dict('records'),
            'chain_analysis': chain_analysis,
            'investigation_summary': self._create_investigation_summary(
                transaction, audit_trail, journal_entries, approvals, compliance
            )
        }
        
        conn.close()
        return result
    
    def _summarize_trail(self, trail_df: pd.DataFrame) -> Dict[str, Any]:
        """Summarize an audit trail"""
        if trail_df.empty:
            return {'total_entries': 0}
        
        return {
            'total_entries': len(trail_df),
            'date_range': {
                'first_entry': trail_df['timestamp'].min(),
                'last_entry': trail_df['timestamp'].max()
            },
            'operations': trail_df['operation_type'].value_counts().to_dict(),
            'users_involved': trail_df['user_name'].nunique(),
            'risk_levels': trail_df['risk_level'].value_counts().to_dict(),
            'unique_sessions': trail_df['session_id'].nunique()
        }
    
    def _create_timeline(self, trail_df: pd.DataFrame) -> List[Dict[str, Any]]:
        """Create a timeline view of the audit trail"""
        if trail_df.empty:
            return []
        
        timeline = []
        for _, entry in trail_df.iterrows():
            timeline.append({
                'timestamp': entry['timestamp'],
                'operation': entry['operation_type'],
                'user': entry['user_name'],
                'summary': entry['change_summary'],
                'risk_level': entry['risk_level'],
                'details': entry['operation_details']
            })
        
        return timeline
    
    def _find_related_entities(self, conn: sqlite3.Connection, 
                              entity_type: str, entity_id: str) -> List[Dict[str, str]]:
        """Find entities related through data lineage"""
        lineage_query = """
            SELECT DISTINCT target_entity_type, target_entity_id
            FROM data_lineage 
            WHERE source_entity_type = ? AND source_entity_id = ?
            UNION
            SELECT DISTINCT source_entity_type, source_entity_id
            FROM data_lineage 
            WHERE target_entity_type = ? AND target_entity_id = ?
        """
        
        related = pd.read_sql_query(lineage_query, conn, 
                                  params=[entity_type, entity_id, entity_type, entity_id])
        
        return [{'entity_type': row[0], 'entity_id': row[1]} 
                for _, row in related.iterrows()]
    
    def _analyze_activity_patterns(self, audit_df: pd.DataFrame) -> Dict[str, Any]:
        """Analyze user activity patterns"""
        if audit_df.empty:
            return {}
        
        audit_df['timestamp'] = pd.to_datetime(audit_df['timestamp'])
        audit_df['hour'] = audit_df['timestamp'].dt.hour
        audit_df['day_of_week'] = audit_df['timestamp'].dt.dayofweek
        
        return {
            'hourly_distribution': audit_df['hour'].value_counts().sort_index().to_dict(),
            'daily_distribution': audit_df['day_of_week'].value_counts().sort_index().to_dict(),
            'operation_frequency': audit_df['operation_type'].value_counts().to_dict(),
            'entity_interactions': audit_df['entity_type'].value_counts().to_dict(),
            'peak_activity_hour': audit_df['hour'].mode().iloc[0] if not audit_df['hour'].mode().empty else None,
            'most_active_day': audit_df['day_of_week'].mode().iloc[0] if not audit_df['day_of_week'].mode().empty else None
        }
    
    def _assess_user_risk(self, audit_df: pd.DataFrame, sessions_df: pd.DataFrame) -> Dict[str, Any]:
        """Assess risk level for user activity"""
        risk_factors = []
        risk_score = 0
        
        if not audit_df.empty:
            # High-risk operations
            high_risk_ops = len(audit_df[audit_df['risk_level'] == 'high'])
            if high_risk_ops > 0:
                risk_factors.append(f"{high_risk_ops} high-risk operations")
                risk_score += high_risk_ops * 10
            
            # Off-hours activity
            audit_df['hour'] = pd.to_datetime(audit_df['timestamp']).dt.hour
            off_hours = len(audit_df[(audit_df['hour'] < 6) | (audit_df['hour'] > 22)])
            if off_hours > 0:
                risk_factors.append(f"{off_hours} off-hours activities")
                risk_score += off_hours * 5
            
            # Rapid successive changes
            audit_df_sorted = audit_df.sort_values('timestamp')
            time_diffs = pd.to_datetime(audit_df_sorted['timestamp']).diff().dt.total_seconds()
            rapid_changes = len(time_diffs[time_diffs < 60])  # Less than 1 minute apart
            if rapid_changes > 5:
                risk_factors.append(f"{rapid_changes} rapid successive changes")
                risk_score += rapid_changes * 2
        
        # Determine overall risk level
        if risk_score >= 50:
            overall_risk = 'high'
        elif risk_score >= 20:
            overall_risk = 'medium'
        else:
            overall_risk = 'low'
        
        return {
            'overall_risk_level': overall_risk,
            'risk_score': risk_score,
            'risk_factors': risk_factors,
            'recommendations': self._generate_risk_recommendations(overall_risk, risk_factors)
        }
    
    def _detect_off_hours_activity(self, audit_df: pd.DataFrame) -> List[Dict[str, Any]]:
        """Detect activities outside normal business hours"""
        anomalies = []
        
        if audit_df.empty:
            return anomalies
        
        audit_df['hour'] = pd.to_datetime(audit_df['timestamp']).dt.hour
        audit_df['day_of_week'] = pd.to_datetime(audit_df['timestamp']).dt.dayofweek
        
        # Define off-hours (before 6 AM, after 10 PM, weekends)
        off_hours_mask = (
            (audit_df['hour'] < 6) | 
            (audit_df['hour'] > 22) | 
            (audit_df['day_of_week'] >= 5)  # Saturday = 5, Sunday = 6
        )
        
        off_hours_activity = audit_df[off_hours_mask]
        
        if not off_hours_activity.empty:
            for user in off_hours_activity['user_name'].unique():
                user_off_hours = off_hours_activity[off_hours_activity['user_name'] == user]
                
                if len(user_off_hours) > 3:  # More than 3 off-hours activities
                    anomalies.append({
                        'type': 'off_hours_activity',
                        'severity': 'medium',
                        'description': f"User {user} performed {len(user_off_hours)} activities outside business hours",
                        'details': {
                            'user': user,
                            'activity_count': len(user_off_hours),
                            'activities': user_off_hours[['timestamp', 'operation_type', 'entity_type']].to_dict('records')
                        }
                    })
        
        return anomalies
    
    def _detect_volume_anomalies(self, audit_df: pd.DataFrame) -> List[Dict[str, Any]]:
        """Detect unusual volume of activities"""
        anomalies = []
        
        if audit_df.empty:
            return anomalies
        
        # Group by user and day
        audit_df['date'] = pd.to_datetime(audit_df['timestamp']).dt.date
        daily_activity = audit_df.groupby(['user_name', 'date']).size().reset_index(name='activity_count')
        
        # Calculate normal activity range for each user
        user_stats = daily_activity.groupby('user_name')['activity_count'].agg(['mean', 'std']).reset_index()
        
        for _, user_stat in user_stats.iterrows():
            user = user_stat['user_name']
            mean_activity = user_stat['mean']
            std_activity = user_stat['std'] if not pd.isna(user_stat['std']) else 0
            
            # Define threshold as mean + 2*std
            threshold = mean_activity + 2 * std_activity
            
            user_daily = daily_activity[daily_activity['user_name'] == user]
            high_volume_days = user_daily[user_daily['activity_count'] > threshold]
            
            if not high_volume_days.empty:
                for _, day_data in high_volume_days.iterrows():
                    if day_data['activity_count'] > threshold:
                        anomalies.append({
                            'type': 'high_volume_activity',
                            'severity': 'medium' if day_data['activity_count'] > threshold * 1.5 else 'low',
                            'description': f"User {user} had unusually high activity ({day_data['activity_count']} actions) on {day_data['date']}",
                            'details': {
                                'user': user,
                                'date': str(day_data['date']),
                                'activity_count': day_data['activity_count'],
                                'normal_range': f"{mean_activity:.1f} ± {std_activity:.1f}"
                            }
                        })
        
        return anomalies
    
    def _detect_user_anomalies(self, audit_df: pd.DataFrame) -> List[Dict[str, Any]]:
        """Detect suspicious user behavior patterns"""
        anomalies = []
        
        if audit_df.empty:
            return anomalies
        
        # Detect users accessing entities they don't normally access
        user_entity_patterns = audit_df.groupby('user_name')['entity_type'].apply(list).to_dict()
        
        for user, entity_types in user_entity_patterns.items():
            entity_counts = pd.Series(entity_types).value_counts()
            
            # Flag if user accessed a type they rarely access (less than 5% of their activity)
            rare_accesses = entity_counts[entity_counts / entity_counts.sum() < 0.05]
            
            if len(rare_accesses) > 0:
                anomalies.append({
                    'type': 'unusual_entity_access',
                    'severity': 'low',
                    'description': f"User {user} accessed entity types they rarely interact with",
                    'details': {
                        'user': user,
                        'rare_entity_types': rare_accesses.to_dict(),
                        'normal_pattern': entity_counts.head(3).to_dict()
                    }
                })
        
        return anomalies
    
    def _detect_integrity_anomalies(self, conn: sqlite3.Connection, audit_df: pd.DataFrame) -> List[Dict[str, Any]]:
        """Detect data integrity issues"""
        anomalies = []
        
        # Check for missing data hashes
        missing_hash = audit_df[audit_df['data_hash'].isna()]
        if not missing_hash.empty:
            anomalies.append({
                'type': 'missing_data_hash',
                'severity': 'high',
                'description': f"{len(missing_hash)} audit entries missing data integrity hashes",
                'details': {
                    'affected_entries': len(missing_hash),
                    'sample_entries': missing_hash[['audit_id', 'timestamp', 'operation_type']].head().to_dict('records')
                }
            })
        
        # Check for entries with verification status issues
        unverified = audit_df[audit_df['verification_status'] == 'pending_verification']
        if len(unverified) > 10:  # More than 10 unverified entries is suspicious
            anomalies.append({
                'type': 'many_unverified_entries',
                'severity': 'medium',
                'description': f"{len(unverified)} audit entries remain unverified",
                'details': {
                    'unverified_count': len(unverified),
                    'oldest_unverified': unverified['timestamp'].min() if not unverified.empty else None
                }
            })
        
        return anomalies
    
    def _detect_compliance_anomalies(self, conn: sqlite3.Connection, audit_df: pd.DataFrame) -> List[Dict[str, Any]]:
        """Detect compliance-related anomalies"""
        anomalies = []
        
        # Get recent compliance failures
        compliance_query = """
            SELECT * FROM compliance_checks 
            WHERE check_result = 'FAIL' 
            AND check_date >= date('now', '-7 days')
        """
        
        failed_compliance = pd.read_sql_query(compliance_query, conn)
        
        if not failed_compliance.empty:
            # Group by rule name
            rule_failures = failed_compliance.groupby('rule_name').size().sort_values(ascending=False)
            
            for rule_name, failure_count in rule_failures.items():
                if failure_count > 5:  # More than 5 failures for same rule
                    anomalies.append({
                        'type': 'repeated_compliance_failure',
                        'severity': 'high',
                        'description': f"Rule '{rule_name}' failed {failure_count} times in the last 7 days",
                        'details': {
                            'rule_name': rule_name,
                            'failure_count': failure_count,
                            'affected_entities': failed_compliance[failed_compliance['rule_name'] == rule_name]['entity_id'].tolist()
                        }
                    })
        
        return anomalies
    
    def _analyze_compliance_trends(self, compliance_df: pd.DataFrame, 
                                 start_date: datetime, end_date: datetime) -> Dict[str, Any]:
        """Analyze compliance trends over time"""
        if compliance_df.empty:
            return {}
        
        compliance_df['check_date'] = pd.to_datetime(compliance_df['check_date'])
        compliance_df['date'] = compliance_df['check_date'].dt.date
        
        # Daily compliance rates
        daily_compliance = compliance_df.groupby('date').agg({
            'check_result': ['count', lambda x: (x == 'PASS').sum()]
        })
        daily_compliance.columns = ['total_checks', 'passed_checks']
        daily_compliance['pass_rate'] = (daily_compliance['passed_checks'] / daily_compliance['total_checks'] * 100).round(2)
        
        return {
            'daily_trends': daily_compliance.to_dict('index'),
            'overall_trend': 'improving' if daily_compliance['pass_rate'].iloc[-1] > daily_compliance['pass_rate'].iloc[0] else 'declining',
            'average_pass_rate': daily_compliance['pass_rate'].mean().round(2),
            'best_day': daily_compliance['pass_rate'].idxmax(),
            'worst_day': daily_compliance['pass_rate'].idxmin()
        }
    
    def _generate_compliance_recommendations(self, failed_checks: pd.DataFrame, 
                                           compliance_by_rule: Dict) -> List[str]:
        """Generate recommendations based on compliance analysis"""
        recommendations = []
        
        if not failed_checks.empty:
            # Most failed rule
            most_failed_rule = failed_checks['rule_name'].value_counts().index[0]
            recommendations.append(f"Focus on addressing '{most_failed_rule}' rule - highest failure rate")
            
            # High severity failures
            high_severity = failed_checks[failed_checks['severity_level'] == 'high']
            if not high_severity.empty:
                recommendations.append(f"Immediate attention required for {len(high_severity)} high-severity compliance failures")
        
        # Rules with low pass rates
        for rule_name, stats in compliance_by_rule.items():
            if stats['pass_rate'] < 80:
                recommendations.append(f"Improve processes for '{rule_name}' rule (current pass rate: {stats['pass_rate']:.1f}%)")
        
        return recommendations
    
    def _build_lineage_graph(self, conn: sqlite3.Connection, entity_type: str, 
                            entity_id: str, max_depth: int):
        """Build a directed graph of data lineage"""
        if not HAS_NETWORKX:
            return None
        
        graph = nx.DiGraph()
        visited = set()
        to_process = [(entity_type, entity_id, 0)]
        
        while to_process and max_depth > 0:
            current_type, current_id, depth = to_process.pop(0)
            current_node = f"{current_type}:{current_id}"
            
            if current_node in visited or depth >= max_depth:
                continue
            
            visited.add(current_node)
            graph.add_node(current_node, entity_type=current_type, entity_id=current_id, depth=depth)
            
            # Find connected entities
            lineage_query = """
                SELECT source_entity_type, source_entity_id, target_entity_type, target_entity_id,
                       transformation_type, transformation_details
                FROM data_lineage 
                WHERE (source_entity_type = ? AND source_entity_id = ?) 
                   OR (target_entity_type = ? AND target_entity_id = ?)
            """
            
            lineage_data = pd.read_sql_query(lineage_query, conn, 
                                           params=[current_type, current_id, current_type, current_id])
            
            for _, row in lineage_data.iterrows():
                source_node = f"{row['source_entity_type']}:{row['source_entity_id']}"
                target_node = f"{row['target_entity_type']}:{row['target_entity_id']}"
                
                graph.add_edge(source_node, target_node, 
                             transformation_type=row['transformation_type'],
                             transformation_details=row['transformation_details'])
                
                # Add to processing queue
                if source_node not in visited:
                    to_process.append((row['source_entity_type'], row['source_entity_id'], depth + 1))
                if target_node not in visited:
                    to_process.append((row['target_entity_type'], row['target_entity_id'], depth + 1))
        
        return graph
    
    def _find_lineage_paths(self, graph, root_node: str) -> List[List[str]]:
        """Find all paths in the lineage graph"""
        if not HAS_NETWORKX or graph is None:
            return []
        
        paths = []
        
        # Find all paths from root to all other nodes
        for node in graph.nodes():
            if node != root_node:
                try:
                    for path in nx.all_simple_paths(graph, root_node, node):
                        paths.append(path)
                except nx.NetworkXNoPath:
                    continue
        
        return paths
    
    def _get_transformation_details(self, conn: sqlite3.Connection, graph) -> List[Dict[str, Any]]:
        """Get detailed transformation information"""
        if not HAS_NETWORKX or graph is None:
            return []
        
        transformations = []
        
        for source, target, data in graph.edges(data=True):
            transformations.append({
                'source': source,
                'target': target,
                'transformation_type': data.get('transformation_type'),
                'transformation_details': data.get('transformation_details')
            })
        
        return transformations
    
    def _analyze_lineage_impact(self, graph, root_node: str) -> Dict[str, Any]:
        """Analyze the impact of changes to the root entity"""
        if not HAS_NETWORKX or graph is None:
            return {
                'direct_dependencies': 0,
                'total_downstream_impact': 0,
                'upstream_dependencies': 0,
                'critical_path_length': 0,
                'impact_summary': f"NetworkX not available - basic lineage analysis for {root_node}"
            }
        
        # Find all downstream entities
        downstream = list(nx.descendants(graph, root_node))
        upstream = list(nx.ancestors(graph, root_node))
        
        return {
            'direct_dependencies': len(list(graph.successors(root_node))),
            'total_downstream_impact': len(downstream),
            'upstream_dependencies': len(upstream),
            'critical_path_length': max([len(path) for path in nx.all_simple_paths(graph, root_node, node) 
                                       for node in downstream] + [0]),
            'impact_summary': f"Changes to {root_node} could affect {len(downstream)} downstream entities"
        }
    
    def _analyze_transaction_chain(self, audit_df: pd.DataFrame, journal_df: pd.DataFrame, 
                                 approvals_df: pd.DataFrame) -> Dict[str, Any]:
        """Analyze the complete transaction processing chain"""
        chain_analysis = {
            'timeline_events': [],
            'processing_time': None,
            'approval_workflow': [],
            'anomalies': []
        }
        
        # Create timeline of all events
        events = []
        
        for _, audit in audit_df.iterrows():
            events.append({
                'timestamp': audit['timestamp'],
                'type': 'audit',
                'operation': audit['operation_type'],
                'user': audit['user_name'],
                'details': audit['operation_details']
            })
        
        for _, approval in approvals_df.iterrows():
            events.append({
                'timestamp': approval['created_at'],
                'type': 'approval',
                'operation': approval['approval_status'],
                'user': approval['approver_id'],
                'details': f"Workflow step {approval['workflow_step']}"
            })
        
        # Sort by timestamp
        events.sort(key=lambda x: x['timestamp'])
        chain_analysis['timeline_events'] = events
        
        # Calculate processing time
        if events:
            start_time = pd.to_datetime(events[0]['timestamp'])
            end_time = pd.to_datetime(events[-1]['timestamp'])
            chain_analysis['processing_time'] = str(end_time - start_time)
        
        # Analyze approval workflow
        if not approvals_df.empty:
            chain_analysis['approval_workflow'] = approvals_df.sort_values('workflow_step').to_dict('records')
        
        # Detect anomalies in the chain
        if len(events) > 1:
            # Check for rapid successive changes
            time_diffs = []
            for i in range(1, len(events)):
                diff = pd.to_datetime(events[i]['timestamp']) - pd.to_datetime(events[i-1]['timestamp'])
                time_diffs.append(diff.total_seconds())
            
            if any(diff < 10 for diff in time_diffs):  # Less than 10 seconds between events
                chain_analysis['anomalies'].append("Rapid successive changes detected")
        
        return chain_analysis
    
    def _create_investigation_summary(self, transaction_df: pd.DataFrame, audit_df: pd.DataFrame,
                                    journal_df: pd.DataFrame, approvals_df: pd.DataFrame,
                                    compliance_df: pd.DataFrame) -> Dict[str, Any]:
        """Create a summary of the investigation findings"""
        summary = {
            'transaction_status': transaction_df['status'].iloc[0] if not transaction_df.empty else 'unknown',
            'total_audit_entries': len(audit_df),
            'users_involved': audit_df['user_name'].nunique() if not audit_df.empty else 0,
            'approval_required': not approvals_df.empty,
            'compliance_issues': len(compliance_df[compliance_df['check_result'] == 'FAIL']) if not compliance_df.empty else 0,
            'risk_assessment': 'high' if len(audit_df[audit_df['risk_level'] == 'high']) > 0 else 'medium' if len(audit_df[audit_df['risk_level'] == 'medium']) > 0 else 'low',
            'journal_entries_count': len(journal_df)
        }
        
        # Generate investigation conclusion
        if summary['compliance_issues'] > 0:
            summary['conclusion'] = 'Transaction has compliance violations requiring attention'
        elif summary['risk_assessment'] == 'high':
            summary['conclusion'] = 'Transaction flagged as high risk'
        elif summary['approval_required'] and approvals_df['approval_status'].iloc[0] == 'pending':
            summary['conclusion'] = 'Transaction pending approval'
        else:
            summary['conclusion'] = 'Transaction appears to be processed normally'
        
        return summary
    
    def _generate_risk_recommendations(self, risk_level: str, risk_factors: List[str]) -> List[str]:
        """Generate recommendations based on risk assessment"""
        recommendations = []
        
        if risk_level == 'high':
            recommendations.append("Immediate review of user activity required")
            recommendations.append("Consider temporary access restriction")
            recommendations.append("Escalate to security team")
        elif risk_level == 'medium':
            recommendations.append("Monitor user activity closely")
            recommendations.append("Review with user's manager")
        else:
            recommendations.append("Continue normal monitoring")
        
        # Specific recommendations based on risk factors
        if any('off-hours' in factor for factor in risk_factors):
            recommendations.append("Implement off-hours activity approval requirements")
        
        if any('rapid' in factor for factor in risk_factors):
            recommendations.append("Implement rate limiting for critical operations")
        
        return recommendations