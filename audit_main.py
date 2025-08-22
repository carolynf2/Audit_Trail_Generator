#!/usr/bin/env python3

import argparse
import sys
import os
from datetime import datetime, timedelta
import json
from audit_database import AuditDatabase
from audit_logger import AuditLogger
from audit_analyzer import AuditTrailAnalyzer as AuditAnalyzer
from audit_reporter import AuditReporter

class AuditTrailCLI:
    def __init__(self):
        self.db = AuditDatabase()
        self.logger = AuditLogger()
        self.analyzer = AuditAnalyzer()
        self.reporter = AuditReporter()
    
    def setup_database(self):
        """Initialize the audit trail database"""
        print("Setting up audit trail database...")
        try:
            self.db.init_database()
            print("[OK] Database initialized successfully")
            return True
        except Exception as e:
            print(f"[ERROR] Error initializing database: {e}")
            return False
    
    def generate_sample_data(self, num_transactions=1000):
        """Generate sample audit data for testing"""
        print(f"Generating {num_transactions} sample audit transactions...")
        
        try:
            import random
            from datetime import datetime, timedelta
            
            # Set up session context for sample data generation
            self.logger.set_session_context(
                user_id=999,
                user_name='system_generator',
                user_role='SYSTEM',
                session_id=f'SAMPLE_DATA_{datetime.now().strftime("%Y%m%d_%H%M%S")}',
                ip_address='127.0.0.1',
                user_agent='Sample Data Generator'
            )
            
            users = ['user001', 'user002', 'user003', 'admin001', 'manager001']
            operations = ['CREATE', 'UPDATE', 'DELETE', 'LOGIN', 'LOGOUT', 'APPROVE', 'REJECT']
            entities = ['financial_transaction', 'user', 'account', 'journal_entry', 'document']
            risk_levels = ['low', 'medium', 'high', 'critical']
            
            for i in range(num_transactions):
                # Random transaction data
                user_id = random.choice(users)
                operation = random.choice(operations)
                entity_type = random.choice(entities)
                entity_id = f"{entity_type}_{random.randint(1000, 9999)}"
                risk_level = random.choices(risk_levels, weights=[50, 30, 15, 5])[0]
                
                # Generate operation details based on operation type
                if operation == 'CREATE':
                    details = f"Created new {entity_type} with ID {entity_id}"
                elif operation == 'UPDATE':
                    details = f"Updated {entity_type} {entity_id}"
                elif operation == 'DELETE':
                    details = f"Deleted {entity_type} {entity_id}"
                elif operation == 'LOGIN':
                    details = f"User {user_id} logged in successfully"
                elif operation == 'LOGOUT':
                    details = f"User {user_id} logged out"
                elif operation == 'APPROVE':
                    details = f"Approved {entity_type} {entity_id}"
                elif operation == 'REJECT':
                    details = f"Rejected {entity_type} {entity_id}"
                
                # Random old/new values for updates
                old_values = None
                new_values = None
                if operation == 'UPDATE':
                    old_values = {"amount": random.randint(100, 1000), "status": "pending"}
                    new_values = {"amount": random.randint(100, 1000), "status": "approved"}
                
                # Random compliance flags for high-risk transactions
                compliance_flags = []
                if risk_level in ['high', 'critical']:
                    compliance_flags = random.choices([
                        'large_amount', 'after_hours', 'unusual_pattern', 'policy_violation'
                    ], k=random.randint(0, 2))
                
                # Log the audit transaction
                audit_id = self.logger.log_transaction(
                    operation_type=operation,
                    entity_type=entity_type,
                    entity_id=entity_id,
                    operation_details=details,
                    old_values=old_values,
                    new_values=new_values,
                    change_summary=f"{operation} operation on {entity_type}",
                    risk_level=risk_level,
                    compliance_flags=compliance_flags,
                    source_system='SAMPLE_DATA_GENERATOR'
                )
                
                if (i + 1) % 100 == 0:
                    print(f"  Generated {i + 1}/{num_transactions} transactions...")
            
            print(f"[OK] Successfully generated {num_transactions} sample audit transactions")
            return True
            
        except Exception as e:
            print(f"[ERROR] Error generating sample data: {e}")
            return False
    
    def search_transactions(self, search_term=None, user_id=None, entity_type=None, 
                          risk_level=None, start_date=None, end_date=None, limit=50):
        """Search audit transactions"""
        print("Searching audit transactions...")
        
        try:
            conn = self.db.get_connection()
            
            # Build search query
            where_conditions = []
            params = []
            
            if search_term:
                where_conditions.append("(operation_details LIKE ? OR entity_id LIKE ?)")
                params.extend([f"%{search_term}%", f"%{search_term}%"])
            
            if user_id:
                where_conditions.append("user_id = ?")
                params.append(user_id)
            
            if entity_type:
                where_conditions.append("entity_type = ?")
                params.append(entity_type)
            
            if risk_level:
                where_conditions.append("risk_level = ?")
                params.append(risk_level)
            
            if start_date:
                where_conditions.append("date(timestamp) >= ?")
                params.append(start_date)
            
            if end_date:
                where_conditions.append("date(timestamp) <= ?")
                params.append(end_date)
            
            where_clause = " AND ".join(where_conditions) if where_conditions else "1=1"
            
            query = f"""
                SELECT audit_id, timestamp, operation_type, entity_type, entity_id, 
                       user_id, operation_details, risk_level
                FROM audit_log 
                WHERE {where_clause}
                ORDER BY timestamp DESC
                LIMIT ?
            """
            params.append(limit)
            
            results = conn.execute(query, params).fetchall()
            
            if results:
                print(f"\nFound {len(results)} transactions:")
                print("-" * 120)
                print(f"{'Audit ID':<12} {'Timestamp':<20} {'Operation':<10} {'Entity Type':<15} {'Entity ID':<15} {'User ID':<10} {'Risk':<8} {'Details'}")
                print("-" * 120)
                
                for row in results:
                    audit_id, timestamp, operation, entity_type, entity_id, user_id, details, risk = row
                    print(f"{audit_id:<12} {timestamp:<20} {operation:<10} {entity_type:<15} {entity_id:<15} {user_id:<10} {risk:<8} {details[:40]}...")
            else:
                print("No transactions found matching your criteria")
            
            conn.close()
            return True
            
        except Exception as e:
            print(f"[ERROR] Error searching transactions: {e}")
            return False
    
    def analyze_user_activity(self, user_id, start_date=None, end_date=None):
        """Analyze user activity"""
        print(f"Analyzing activity for user: {user_id}")
        
        try:
            if not start_date:
                start_date = (datetime.now() - timedelta(days=30)).date()
            if not end_date:
                end_date = datetime.now().date()
            
            summary = self.analyzer.analyze_user_activity(user_id, start_date, end_date)
            
            if summary:
                print(f"\nUser Activity Summary for {user_id} ({start_date} to {end_date}):")
                print("-" * 60)
                print(f"Total Actions: {summary.get('total_actions', 0)}")
                print(f"High Risk Actions: {summary.get('high_risk_actions', 0)}")
                print(f"Login Sessions: {summary.get('login_sessions', 0)}")
                print(f"Failed Operations: {summary.get('failed_operations', 0)}")
                print(f"Most Common Operation: {summary.get('most_common_operation', 'N/A')}")
                print(f"Risk Distribution: {summary.get('risk_distribution', {})}")
                
                # Get recent actions
                recent_actions = summary.get('recent_actions', [])
                if recent_actions:
                    print(f"\nRecent Actions (last 10):")
                    print("-" * 80)
                    for action in recent_actions[:10]:
                        print(f"  {action['timestamp']} - {action['operation_type']} - {action['entity_type']} - {action['risk_level']}")
            else:
                print(f"No activity found for user {user_id}")
            
            return True
            
        except Exception as e:
            print(f"[ERROR] Error analyzing user activity: {e}")
            return False
    
    def trace_data_lineage(self, entity_id, entity_type):
        """Trace data lineage for an entity"""
        print(f"Tracing data lineage for {entity_type}: {entity_id}")
        
        try:
            lineage_data = self.analyzer.trace_data_lineage(entity_type, entity_id)
            
            if lineage_data:
                print(f"\nData Lineage for {entity_type}: {entity_id}")
                print("-" * 100)
                print(f"{'Timestamp':<20} {'Operation':<10} {'User':<12} {'Details':<30} {'Risk':<8}")
                print("-" * 100)
                
                for record in lineage_data:
                    timestamp = record['timestamp']
                    operation = record['operation_type']
                    user_id = record['user_id']
                    details = record['operation_details'][:30]
                    risk = record['risk_level']
                    
                    print(f"{timestamp:<20} {operation:<10} {user_id:<12} {details:<30} {risk:<8}")
                
                # Impact analysis
                impact = self.analyzer.analyze_entity_impact(entity_id, entity_type)
                if impact:
                    print(f"\nImpact Analysis:")
                    print(f"Upstream Dependencies: {len(impact.get('upstream_entities', []))}")
                    print(f"Downstream Impact: {len(impact.get('downstream_entities', []))}")
            else:
                print(f"No lineage data found for {entity_type}: {entity_id}")
            
            return True
            
        except Exception as e:
            print(f"[ERROR] Error tracing data lineage: {e}")
            return False
    
    def generate_report(self, report_type, output_file=None, start_date=None, end_date=None, user_id=None):
        """Generate audit reports"""
        print(f"Generating {report_type} report...")
        
        try:
            if not start_date:
                start_date = (datetime.now() - timedelta(days=30)).date()
            else:
                start_date = datetime.strptime(start_date, '%Y-%m-%d').date()
                
            if not end_date:
                end_date = datetime.now().date()
            else:
                end_date = datetime.strptime(end_date, '%Y-%m-%d').date()
            
            # Generate report based on type
            if report_type == 'executive':
                report_data = self.reporter.generate_executive_summary(start_date, end_date)
            elif report_type == 'detailed':
                report_data = self.reporter.generate_detailed_audit_report(start_date, end_date)
            elif report_type == 'user':
                report_data = self.reporter.generate_user_activity_report(user_id, start_date, end_date)
            elif report_type == 'compliance':
                report_data = self.reporter.generate_compliance_report(start_date, end_date)
            else:
                print(f"Unknown report type: {report_type}")
                return False
            
            if report_data:
                # Display summary
                if 'summary' in report_data:
                    summary = report_data['summary']
                    print(f"\nReport Summary:")
                    print("-" * 40)
                    for key, value in summary.items():
                        print(f"{key.replace('_', ' ').title()}: {value}")
                
                # Export if output file specified
                if output_file:
                    if output_file.endswith('.csv'):
                        csv_data = self.reporter.export_to_csv(report_data)
                        with open(output_file, 'w', newline='', encoding='utf-8') as f:
                            f.write(csv_data)
                        print(f"[OK] Report exported to {output_file}")
                    
                    elif output_file.endswith('.html'):
                        html_data = self.reporter.export_to_html(report_data, report_type)
                        with open(output_file, 'w', encoding='utf-8') as f:
                            f.write(html_data)
                        print(f"[OK] Report exported to {output_file}")
                    
                    else:
                        # Default to JSON
                        with open(output_file, 'w', encoding='utf-8') as f:
                            json.dump(report_data, f, indent=2, default=str)
                        print(f"[OK] Report exported to {output_file}")
                
                return True
            else:
                print("Failed to generate report")
                return False
            
        except Exception as e:
            print(f"[ERROR] Error generating report: {e}")
            return False
    
    def start_dashboard(self):
        """Start the interactive dashboard"""
        print("Starting audit trail dashboard...")
        
        try:
            import subprocess
            import sys
            
            # Check if streamlit is available
            try:
                import streamlit
            except ImportError:
                print("Error: Streamlit is not installed. Please install it with:")
                print("pip install streamlit")
                return False
            
            # Start the dashboard
            cmd = [sys.executable, "-m", "streamlit", "run", "audit_dashboard.py"]
            subprocess.run(cmd)
            
            return True
            
        except Exception as e:
            print(f"[ERROR] Error starting dashboard: {e}")
            return False

def main():
    parser = argparse.ArgumentParser(description='Audit Trail Management System')
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # Setup command
    setup_parser = subparsers.add_parser('setup', help='Initialize the audit trail database')
    
    # Generate sample data command
    sample_parser = subparsers.add_parser('sample', help='Generate sample audit data')
    sample_parser.add_argument('--count', type=int, default=1000, help='Number of transactions to generate')
    
    # Search command
    search_parser = subparsers.add_parser('search', help='Search audit transactions')
    search_parser.add_argument('--term', help='Search term')
    search_parser.add_argument('--user', help='User ID')
    search_parser.add_argument('--entity-type', help='Entity type')
    search_parser.add_argument('--risk-level', help='Risk level')
    search_parser.add_argument('--start-date', help='Start date (YYYY-MM-DD)')
    search_parser.add_argument('--end-date', help='End date (YYYY-MM-DD)')
    search_parser.add_argument('--limit', type=int, default=50, help='Maximum results to return')
    
    # User activity command
    user_parser = subparsers.add_parser('user', help='Analyze user activity')
    user_parser.add_argument('user_id', help='User ID to analyze')
    user_parser.add_argument('--start-date', help='Start date (YYYY-MM-DD)')
    user_parser.add_argument('--end-date', help='End date (YYYY-MM-DD)')
    
    # Data lineage command
    lineage_parser = subparsers.add_parser('lineage', help='Trace data lineage')
    lineage_parser.add_argument('entity_id', help='Entity ID to trace')
    lineage_parser.add_argument('entity_type', help='Entity type')
    
    # Report command
    report_parser = subparsers.add_parser('report', help='Generate audit reports')
    report_parser.add_argument('type', choices=['executive', 'detailed', 'user', 'compliance'], 
                              help='Report type')
    report_parser.add_argument('--output', help='Output file path')
    report_parser.add_argument('--start-date', help='Start date (YYYY-MM-DD)')
    report_parser.add_argument('--end-date', help='End date (YYYY-MM-DD)')
    report_parser.add_argument('--user', help='User ID (for user reports)')
    
    # Dashboard command
    dashboard_parser = subparsers.add_parser('dashboard', help='Start interactive dashboard')
    
    # Parse arguments
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return
    
    # Initialize CLI
    cli = AuditTrailCLI()
    
    # Execute command
    success = False
    
    if args.command == 'setup':
        success = cli.setup_database()
    
    elif args.command == 'sample':
        success = cli.generate_sample_data(args.count)
    
    elif args.command == 'search':
        success = cli.search_transactions(
            search_term=args.term,
            user_id=args.user,
            entity_type=args.entity_type,
            risk_level=args.risk_level,
            start_date=args.start_date,
            end_date=args.end_date,
            limit=args.limit
        )
    
    elif args.command == 'user':
        success = cli.analyze_user_activity(
            user_id=args.user_id,
            start_date=args.start_date,
            end_date=args.end_date
        )
    
    elif args.command == 'lineage':
        success = cli.trace_data_lineage(args.entity_id, args.entity_type)
    
    elif args.command == 'report':
        success = cli.generate_report(
            report_type=args.type,
            output_file=args.output,
            start_date=args.start_date,
            end_date=args.end_date,
            user_id=args.user
        )
    
    elif args.command == 'dashboard':
        success = cli.start_dashboard()
    
    # Exit with appropriate code
    sys.exit(0 if success else 1)

if __name__ == '__main__':
    main()