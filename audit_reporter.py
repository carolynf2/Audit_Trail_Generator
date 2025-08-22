import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import sqlite3
import json
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
import io
import base64

class AuditReporter:
    def __init__(self, db_path="audit_trail.db"):
        self.db_path = db_path
        
    def generate_executive_summary(self, start_date: datetime = None, 
                                 end_date: datetime = None) -> Dict[str, Any]:
        """Generate executive summary report"""
        conn = sqlite3.connect(self.db_path)
        
        if not start_date:
            start_date = datetime.now() - timedelta(days=30)
        if not end_date:
            end_date = datetime.now()
        
        # Key metrics
        metrics = self._calculate_key_metrics(conn, start_date, end_date)
        
        # Risk assessment
        risk_assessment = self._assess_overall_risk(conn, start_date, end_date)
        
        # Compliance overview
        compliance_overview = self._get_compliance_overview(conn, start_date, end_date)
        
        # Top issues
        top_issues = self._identify_top_issues(conn, start_date, end_date)
        
        # Trends
        trends = self._analyze_trends(conn, start_date, end_date)
        
        report = {
            'report_info': {
                'report_type': 'Executive Summary',
                'period': {
                    'start_date': start_date.isoformat(),
                    'end_date': end_date.isoformat(),
                    'days_covered': (end_date - start_date).days
                },
                'generated_at': datetime.now().isoformat()
            },
            'key_metrics': metrics,
            'risk_assessment': risk_assessment,
            'compliance_overview': compliance_overview,
            'top_issues': top_issues,
            'trends': trends,
            'recommendations': self._generate_executive_recommendations(metrics, risk_assessment, compliance_overview)
        }
        
        conn.close()
        return report
    
    def generate_detailed_audit_report(self, entity_type: str = None, 
                                     user_id: int = None,
                                     start_date: datetime = None,
                                     end_date: datetime = None) -> Dict[str, Any]:
        """Generate detailed audit report with filters"""
        conn = sqlite3.connect(self.db_path)
        
        if not start_date:
            start_date = datetime.now() - timedelta(days=7)
        if not end_date:
            end_date = datetime.now()
        
        # Build query with filters
        base_query = """
            SELECT al.*, u.full_name, u.role, u.department
            FROM audit_log al
            LEFT JOIN users u ON al.user_id = u.id
            WHERE al.timestamp BETWEEN ? AND ?
        """
        params = [start_date, end_date]
        
        if entity_type:
            base_query += " AND al.entity_type = ?"
            params.append(entity_type)
        
        if user_id:
            base_query += " AND al.user_id = ?"
            params.append(user_id)
        
        base_query += " ORDER BY al.timestamp DESC"
        
        audit_data = pd.read_sql_query(base_query, conn, params=params)
        
        # Analysis sections
        analysis = {
            'activity_summary': self._analyze_activity_summary(audit_data),
            'user_activity': self._analyze_user_activity_detailed(audit_data),
            'operation_breakdown': self._analyze_operations(audit_data),
            'risk_analysis': self._analyze_risk_levels(audit_data),
            'temporal_analysis': self._analyze_temporal_patterns(audit_data),
            'session_analysis': self._analyze_sessions(conn, audit_data, start_date, end_date)
        }
        
        # Compliance checks for the period
        compliance_query = """
            SELECT * FROM compliance_checks 
            WHERE check_date BETWEEN ? AND ?
        """
        if entity_type:
            compliance_query += " AND entity_type = ?"
            compliance_params = [start_date, end_date, entity_type]
        else:
            compliance_params = [start_date, end_date]
        
        compliance_data = pd.read_sql_query(compliance_query, conn, params=compliance_params)
        
        report = {
            'report_info': {
                'report_type': 'Detailed Audit Report',
                'filters': {
                    'entity_type': entity_type,
                    'user_id': user_id,
                    'start_date': start_date.isoformat(),
                    'end_date': end_date.isoformat()
                },
                'generated_at': datetime.now().isoformat()
            },
            'summary_statistics': {
                'total_audit_entries': len(audit_data),
                'unique_users': audit_data['user_id'].nunique() if not audit_data.empty else 0,
                'unique_entities': audit_data['entity_id'].nunique() if not audit_data.empty else 0,
                'unique_sessions': audit_data['session_id'].nunique() if not audit_data.empty else 0,
                'compliance_checks': len(compliance_data)
            },
            'audit_entries': audit_data.to_dict('records'),
            'compliance_checks': compliance_data.to_dict('records'),
            'analysis': analysis,
            'detailed_findings': self._generate_detailed_findings(audit_data, compliance_data)
        }
        
        conn.close()
        return report
    
    def generate_user_activity_report(self, user_id: int, 
                                    start_date: datetime = None,
                                    end_date: datetime = None) -> Dict[str, Any]:
        """Generate comprehensive user activity report"""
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
        
        # Get user's audit trail
        audit_query = """
            SELECT * FROM audit_log 
            WHERE user_id = ? AND timestamp BETWEEN ? AND ?
            ORDER BY timestamp DESC
        """
        user_audit = pd.read_sql_query(audit_query, conn, params=[user_id, start_date, end_date])
        
        # Get user's sessions
        session_query = """
            SELECT * FROM user_sessions 
            WHERE user_id = ? AND login_time BETWEEN ? AND ?
            ORDER BY login_time DESC
        """
        user_sessions = pd.read_sql_query(session_query, conn, params=[user_id, start_date, end_date])
        
        # Detailed analysis
        activity_patterns = self._analyze_user_patterns(user_audit, user_sessions)
        behavior_analysis = self._analyze_user_behavior(user_audit)
        access_patterns = self._analyze_access_patterns(user_audit)
        risk_indicators = self._identify_risk_indicators(user_audit, user_sessions)
        
        # Peer comparison
        peer_comparison = self._compare_with_peers(conn, user_id, user_audit, start_date, end_date)
        
        report = {
            'report_info': {
                'report_type': 'User Activity Report',
                'user_id': user_id,
                'period': {
                    'start_date': start_date.isoformat(),
                    'end_date': end_date.isoformat()
                },
                'generated_at': datetime.now().isoformat()
            },
            'user_profile': user_info.to_dict('records')[0],
            'activity_summary': {
                'total_actions': len(user_audit),
                'total_sessions': len(user_sessions),
                'average_session_duration': self._calculate_avg_session_duration(user_sessions),
                'most_active_day': activity_patterns.get('most_active_day'),
                'peak_activity_hour': activity_patterns.get('peak_hour')
            },
            'audit_entries': user_audit.to_dict('records'),
            'sessions': user_sessions.to_dict('records'),
            'activity_patterns': activity_patterns,
            'behavior_analysis': behavior_analysis,
            'access_patterns': access_patterns,
            'risk_indicators': risk_indicators,
            'peer_comparison': peer_comparison,
            'recommendations': self._generate_user_recommendations(risk_indicators, behavior_analysis)
        }
        
        conn.close()
        return report
    
    def generate_compliance_report(self, start_date: datetime = None,
                                 end_date: datetime = None) -> Dict[str, Any]:
        """Generate comprehensive compliance report"""
        conn = sqlite3.connect(self.db_path)
        
        if not start_date:
            start_date = datetime.now() - timedelta(days=30)
        if not end_date:
            end_date = datetime.now()
        
        # Get all compliance checks
        compliance_query = """
            SELECT * FROM compliance_checks 
            WHERE check_date BETWEEN ? AND ?
            ORDER BY check_date DESC
        """
        compliance_data = pd.read_sql_query(compliance_query, conn, params=[start_date, end_date])
        
        # Analysis by rule
        rule_analysis = self._analyze_compliance_by_rule(compliance_data)
        
        # Trend analysis
        trend_analysis = self._analyze_compliance_trends(compliance_data)
        
        # Failed checks analysis
        failed_analysis = self._analyze_failed_checks(compliance_data)
        
        # Entity compliance analysis
        entity_analysis = self._analyze_entity_compliance(compliance_data)
        
        # Remediation tracking
        remediation_tracking = self._track_remediation_progress(compliance_data)
        
        report = {
            'report_info': {
                'report_type': 'Compliance Report',
                'period': {
                    'start_date': start_date.isoformat(),
                    'end_date': end_date.isoformat()
                },
                'generated_at': datetime.now().isoformat()
            },
            'overall_compliance': {
                'total_checks': len(compliance_data),
                'passed_checks': len(compliance_data[compliance_data['check_result'] == 'PASS']) if not compliance_data.empty else 0,
                'failed_checks': len(compliance_data[compliance_data['check_result'] == 'FAIL']) if not compliance_data.empty else 0,
                'warning_checks': len(compliance_data[compliance_data['check_result'] == 'WARNING']) if not compliance_data.empty else 0,
                'overall_pass_rate': (len(compliance_data[compliance_data['check_result'] == 'PASS']) / len(compliance_data) * 100) if not compliance_data.empty else 0
            },
            'compliance_checks': compliance_data.to_dict('records'),
            'rule_analysis': rule_analysis,
            'trend_analysis': trend_analysis,
            'failed_analysis': failed_analysis,
            'entity_analysis': entity_analysis,
            'remediation_tracking': remediation_tracking,
            'action_plan': self._generate_compliance_action_plan(failed_analysis, rule_analysis)
        }
        
        conn.close()
        return report
    
    def generate_transaction_investigation_report(self, transaction_id: str) -> Dict[str, Any]:
        """Generate detailed investigation report for a specific transaction"""
        conn = sqlite3.connect(self.db_path)
        
        # Get transaction details
        transaction_query = """
            SELECT ft.*, u.full_name as created_by_name, u.role as created_by_role
            FROM financial_transactions ft
            LEFT JOIN users u ON ft.created_by = u.id
            WHERE ft.transaction_id = ?
        """
        transaction = pd.read_sql_query(transaction_query, conn, params=[transaction_id])
        
        if transaction.empty:
            conn.close()
            return {'error': 'Transaction not found'}
        
        # Get complete audit trail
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
            LEFT JOIN accounts a ON je.account_id = a.id
            WHERE je.transaction_id = ?
        """
        journal_entries = pd.read_sql_query(journal_query, conn, params=[transaction_id])
        
        # Get approvals
        approval_query = """
            SELECT wa.*, u.full_name as approver_name, u.role as approver_role
            FROM workflow_approvals wa
            LEFT JOIN users u ON wa.approver_id = u.id
            WHERE wa.entity_id = ?
        """
        approvals = pd.read_sql_query(approval_query, conn, params=[transaction_id])
        
        # Get compliance checks
        compliance_query = """
            SELECT * FROM compliance_checks 
            WHERE entity_id = ?
        """
        compliance_checks = pd.read_sql_query(compliance_query, conn, params=[transaction_id])
        
        # Investigation analysis
        investigation = self._conduct_transaction_investigation(
            transaction, audit_trail, journal_entries, approvals, compliance_checks
        )
        
        # Timeline reconstruction
        timeline = self._reconstruct_transaction_timeline(audit_trail, approvals)
        
        # Red flags analysis
        red_flags = self._identify_transaction_red_flags(
            transaction, audit_trail, journal_entries, approvals, compliance_checks
        )
        
        report = {
            'report_info': {
                'report_type': 'Transaction Investigation Report',
                'transaction_id': transaction_id,
                'generated_at': datetime.now().isoformat()
            },
            'transaction_details': transaction.to_dict('records')[0],
            'audit_trail': audit_trail.to_dict('records'),
            'journal_entries': journal_entries.to_dict('records'),
            'approvals': approvals.to_dict('records'),
            'compliance_checks': compliance_checks.to_dict('records'),
            'investigation_summary': investigation,
            'timeline': timeline,
            'red_flags': red_flags,
            'conclusions': self._draw_investigation_conclusions(investigation, red_flags),
            'recommendations': self._generate_investigation_recommendations(red_flags, investigation)
        }
        
        conn.close()
        return report
    
    def create_visualizations(self, report_data: Dict[str, Any]) -> Dict[str, str]:
        """Create visualizations for reports (returns base64 encoded images)"""
        visualizations = {}
        
        if 'audit_entries' in report_data and report_data['audit_entries']:
            audit_df = pd.DataFrame(report_data['audit_entries'])
            
            # Activity over time
            if not audit_df.empty:
                audit_df['timestamp'] = pd.to_datetime(audit_df['timestamp'])
                audit_df['date'] = audit_df['timestamp'].dt.date
                daily_activity = audit_df.groupby('date').size()
                
                fig, ax = plt.subplots(figsize=(12, 6))
                daily_activity.plot(kind='line', ax=ax)
                ax.set_title('Daily Audit Activity')
                ax.set_xlabel('Date')
                ax.set_ylabel('Number of Activities')
                
                img_buffer = io.BytesIO()
                plt.savefig(img_buffer, format='png', bbox_inches='tight')
                img_buffer.seek(0)
                visualizations['daily_activity'] = base64.b64encode(img_buffer.getvalue()).decode()
                plt.close()
                
                # User activity distribution
                if 'user_name' in audit_df.columns:
                    user_activity = audit_df['user_name'].value_counts().head(10)
                    
                    fig, ax = plt.subplots(figsize=(10, 6))
                    user_activity.plot(kind='bar', ax=ax)
                    ax.set_title('Top 10 Most Active Users')
                    ax.set_xlabel('User')
                    ax.set_ylabel('Number of Activities')
                    plt.xticks(rotation=45)
                    
                    img_buffer = io.BytesIO()
                    plt.savefig(img_buffer, format='png', bbox_inches='tight')
                    img_buffer.seek(0)
                    visualizations['user_activity'] = base64.b64encode(img_buffer.getvalue()).decode()
                    plt.close()
        
        return visualizations
    
    def export_report_to_html(self, report_data: Dict[str, Any], 
                             output_file: str = None) -> str:
        """Export report to HTML format"""
        if not output_file:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = f"audit_report_{timestamp}.html"
        
        # Generate visualizations
        visualizations = self.create_visualizations(report_data)
        
        # Create HTML content
        html_content = self._generate_html_report(report_data, visualizations)
        
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        return output_file
    
    def export_report_to_csv(self, report_data: Dict[str, Any], 
                           output_prefix: str = None) -> List[str]:
        """Export report data to CSV files"""
        if not output_prefix:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_prefix = f"audit_export_{timestamp}"
        
        exported_files = []
        
        # Export audit entries
        if 'audit_entries' in report_data and report_data['audit_entries']:
            audit_df = pd.DataFrame(report_data['audit_entries'])
            audit_file = f"{output_prefix}_audit_entries.csv"
            audit_df.to_csv(audit_file, index=False)
            exported_files.append(audit_file)
        
        # Export compliance checks
        if 'compliance_checks' in report_data and report_data['compliance_checks']:
            compliance_df = pd.DataFrame(report_data['compliance_checks'])
            compliance_file = f"{output_prefix}_compliance_checks.csv"
            compliance_df.to_csv(compliance_file, index=False)
            exported_files.append(compliance_file)
        
        # Export user sessions if available
        if 'sessions' in report_data and report_data['sessions']:
            sessions_df = pd.DataFrame(report_data['sessions'])
            sessions_file = f"{output_prefix}_user_sessions.csv"
            sessions_df.to_csv(sessions_file, index=False)
            exported_files.append(sessions_file)
        
        return exported_files
    
    # Private helper methods
    def _calculate_key_metrics(self, conn: sqlite3.Connection, 
                             start_date: datetime, end_date: datetime) -> Dict[str, Any]:
        """Calculate key metrics for executive summary"""
        # Total audit entries
        audit_count_query = """
            SELECT COUNT(*) as count FROM audit_log 
            WHERE timestamp BETWEEN ? AND ?
        """
        audit_count = pd.read_sql_query(audit_count_query, conn, params=[start_date, end_date])['count'].iloc[0]
        
        # Unique users active
        users_query = """
            SELECT COUNT(DISTINCT user_id) as count FROM audit_log 
            WHERE timestamp BETWEEN ? AND ?
        """
        active_users = pd.read_sql_query(users_query, conn, params=[start_date, end_date])['count'].iloc[0]
        
        # High-risk activities
        high_risk_query = """
            SELECT COUNT(*) as count FROM audit_log 
            WHERE timestamp BETWEEN ? AND ? AND risk_level = 'high'
        """
        high_risk_count = pd.read_sql_query(high_risk_query, conn, params=[start_date, end_date])['count'].iloc[0]
        
        # Transactions processed
        transaction_query = """
            SELECT COUNT(*) as count FROM financial_transactions 
            WHERE created_at BETWEEN ? AND ?
        """
        transaction_count = pd.read_sql_query(transaction_query, conn, params=[start_date, end_date])['count'].iloc[0]
        
        return {
            'total_audit_entries': audit_count,
            'active_users': active_users,
            'high_risk_activities': high_risk_count,
            'transactions_processed': transaction_count,
            'average_daily_activities': audit_count / max(1, (end_date - start_date).days)
        }
    
    def _assess_overall_risk(self, conn: sqlite3.Connection, 
                           start_date: datetime, end_date: datetime) -> Dict[str, Any]:
        """Assess overall risk level"""
        risk_query = """
            SELECT risk_level, COUNT(*) as count 
            FROM audit_log 
            WHERE timestamp BETWEEN ? AND ?
            GROUP BY risk_level
        """
        risk_data = pd.read_sql_query(risk_query, conn, params=[start_date, end_date])
        
        risk_distribution = risk_data.set_index('risk_level')['count'].to_dict()
        total_activities = sum(risk_distribution.values())
        
        if total_activities == 0:
            return {'overall_risk': 'low', 'risk_distribution': {}, 'risk_score': 0}
        
        # Calculate risk score
        risk_weights = {'low': 1, 'medium': 3, 'high': 5, 'critical': 10}
        risk_score = sum(risk_distribution.get(level, 0) * weight 
                        for level, weight in risk_weights.items()) / total_activities
        
        if risk_score >= 5:
            overall_risk = 'high'
        elif risk_score >= 2:
            overall_risk = 'medium'
        else:
            overall_risk = 'low'
        
        return {
            'overall_risk': overall_risk,
            'risk_score': risk_score,
            'risk_distribution': risk_distribution
        }
    
    def _get_compliance_overview(self, conn: sqlite3.Connection, 
                               start_date: datetime, end_date: datetime) -> Dict[str, Any]:
        """Get compliance overview"""
        compliance_query = """
            SELECT check_result, COUNT(*) as count 
            FROM compliance_checks 
            WHERE check_date BETWEEN ? AND ?
            GROUP BY check_result
        """
        compliance_data = pd.read_sql_query(compliance_query, conn, params=[start_date, end_date])
        
        if compliance_data.empty:
            return {'total_checks': 0, 'pass_rate': 0, 'status': 'no_data'}
        
        result_counts = compliance_data.set_index('check_result')['count'].to_dict()
        total_checks = sum(result_counts.values())
        passed_checks = result_counts.get('PASS', 0)
        pass_rate = (passed_checks / total_checks * 100) if total_checks > 0 else 0
        
        if pass_rate >= 95:
            status = 'excellent'
        elif pass_rate >= 85:
            status = 'good'
        elif pass_rate >= 70:
            status = 'fair'
        else:
            status = 'poor'
        
        return {
            'total_checks': total_checks,
            'pass_rate': pass_rate,
            'status': status,
            'result_breakdown': result_counts
        }
    
    def _identify_top_issues(self, conn: sqlite3.Connection, 
                           start_date: datetime, end_date: datetime) -> List[Dict[str, Any]]:
        """Identify top issues requiring attention"""
        issues = []
        
        # Failed compliance checks
        failed_compliance_query = """
            SELECT rule_name, COUNT(*) as failure_count
            FROM compliance_checks 
            WHERE check_date BETWEEN ? AND ? AND check_result = 'FAIL'
            GROUP BY rule_name
            ORDER BY failure_count DESC
            LIMIT 5
        """
        failed_compliance = pd.read_sql_query(failed_compliance_query, conn, params=[start_date, end_date])
        
        for _, row in failed_compliance.iterrows():
            issues.append({
                'type': 'compliance_failure',
                'description': f"Rule '{row['rule_name']}' failed {row['failure_count']} times",
                'severity': 'high',
                'count': row['failure_count']
            })
        
        # High-risk activities
        high_risk_query = """
            SELECT operation_type, COUNT(*) as count
            FROM audit_log 
            WHERE timestamp BETWEEN ? AND ? AND risk_level = 'high'
            GROUP BY operation_type
            ORDER BY count DESC
            LIMIT 3
        """
        high_risk_activities = pd.read_sql_query(high_risk_query, conn, params=[start_date, end_date])
        
        for _, row in high_risk_activities.iterrows():
            issues.append({
                'type': 'high_risk_activity',
                'description': f"High-risk {row['operation_type']} operations: {row['count']} instances",
                'severity': 'medium',
                'count': row['count']
            })
        
        return sorted(issues, key=lambda x: x['count'], reverse=True)[:10]
    
    def _analyze_trends(self, conn: sqlite3.Connection, 
                       start_date: datetime, end_date: datetime) -> Dict[str, Any]:
        """Analyze trends over the reporting period"""
        # Daily activity trend
        daily_activity_query = """
            SELECT DATE(timestamp) as date, COUNT(*) as activity_count
            FROM audit_log 
            WHERE timestamp BETWEEN ? AND ?
            GROUP BY DATE(timestamp)
            ORDER BY date
        """
        daily_activity = pd.read_sql_query(daily_activity_query, conn, params=[start_date, end_date])
        
        trend_analysis = {}
        
        if not daily_activity.empty:
            activity_counts = daily_activity['activity_count'].tolist()
            
            # Simple trend calculation
            if len(activity_counts) > 1:
                first_half = activity_counts[:len(activity_counts)//2]
                second_half = activity_counts[len(activity_counts)//2:]
                
                first_avg = sum(first_half) / len(first_half)
                second_avg = sum(second_half) / len(second_half)
                
                if second_avg > first_avg * 1.1:
                    trend_analysis['activity_trend'] = 'increasing'
                elif second_avg < first_avg * 0.9:
                    trend_analysis['activity_trend'] = 'decreasing'
                else:
                    trend_analysis['activity_trend'] = 'stable'
                
                trend_analysis['trend_percentage'] = ((second_avg - first_avg) / first_avg * 100) if first_avg > 0 else 0
        
        return trend_analysis
    
    def _generate_executive_recommendations(self, metrics: Dict, risk_assessment: Dict, 
                                          compliance_overview: Dict) -> List[str]:
        """Generate executive recommendations"""
        recommendations = []
        
        if risk_assessment['overall_risk'] == 'high':
            recommendations.append("Immediate review of high-risk activities recommended")
        
        if compliance_overview['pass_rate'] < 85:
            recommendations.append("Compliance improvement initiative required")
        
        if metrics['high_risk_activities'] > metrics['total_audit_entries'] * 0.1:
            recommendations.append("Review risk management procedures")
        
        return recommendations
    
    def _analyze_activity_summary(self, audit_df: pd.DataFrame) -> Dict[str, Any]:
        """Analyze activity summary from audit data"""
        if audit_df.empty:
            return {}
        
        return {
            'total_activities': len(audit_df),
            'unique_entities': audit_df['entity_id'].nunique(),
            'operation_types': audit_df['operation_type'].value_counts().to_dict(),
            'risk_distribution': audit_df['risk_level'].value_counts().to_dict(),
            'date_range': {
                'start': audit_df['timestamp'].min(),
                'end': audit_df['timestamp'].max()
            }
        }
    
    def _analyze_user_activity_detailed(self, audit_df: pd.DataFrame) -> Dict[str, Any]:
        """Detailed user activity analysis"""
        if audit_df.empty:
            return {}
        
        user_activity = audit_df.groupby('user_name').agg({
            'audit_id': 'count',
            'entity_id': 'nunique',
            'risk_level': lambda x: (x == 'high').sum()
        }).rename(columns={'audit_id': 'total_actions', 'entity_id': 'entities_accessed', 'risk_level': 'high_risk_actions'})
        
        return {
            'user_summary': user_activity.to_dict('index'),
            'most_active_user': user_activity['total_actions'].idxmax() if not user_activity.empty else None,
            'highest_risk_user': user_activity['high_risk_actions'].idxmax() if not user_activity.empty else None
        }
    
    def _analyze_operations(self, audit_df: pd.DataFrame) -> Dict[str, Any]:
        """Analyze operation types"""
        if audit_df.empty:
            return {}
        
        operation_stats = audit_df.groupby('operation_type').agg({
            'audit_id': 'count',
            'risk_level': lambda x: (x == 'high').sum()
        }).rename(columns={'audit_id': 'count', 'risk_level': 'high_risk_count'})
        
        return operation_stats.to_dict('index')
    
    def _analyze_risk_levels(self, audit_df: pd.DataFrame) -> Dict[str, Any]:
        """Analyze risk level distribution"""
        if audit_df.empty:
            return {}
        
        risk_analysis = {
            'distribution': audit_df['risk_level'].value_counts().to_dict(),
            'high_risk_operations': audit_df[audit_df['risk_level'] == 'high']['operation_type'].value_counts().to_dict()
        }
        
        total_count = len(audit_df)
        risk_analysis['percentages'] = {
            level: count / total_count * 100 
            for level, count in risk_analysis['distribution'].items()
        }
        
        return risk_analysis
    
    def _analyze_temporal_patterns(self, audit_df: pd.DataFrame) -> Dict[str, Any]:
        """Analyze temporal patterns in audit data"""
        if audit_df.empty:
            return {}
        
        audit_df['timestamp'] = pd.to_datetime(audit_df['timestamp'])
        audit_df['hour'] = audit_df['timestamp'].dt.hour
        audit_df['day_of_week'] = audit_df['timestamp'].dt.day_name()
        
        return {
            'hourly_distribution': audit_df['hour'].value_counts().sort_index().to_dict(),
            'daily_distribution': audit_df['day_of_week'].value_counts().to_dict(),
            'peak_hour': audit_df['hour'].mode().iloc[0] if not audit_df['hour'].mode().empty else None,
            'busiest_day': audit_df['day_of_week'].mode().iloc[0] if not audit_df['day_of_week'].mode().empty else None
        }
    
    def _analyze_sessions(self, conn: sqlite3.Connection, audit_df: pd.DataFrame, 
                         start_date: datetime, end_date: datetime) -> Dict[str, Any]:
        """Analyze session data"""
        session_query = """
            SELECT * FROM user_sessions 
            WHERE login_time BETWEEN ? AND ?
        """
        sessions_df = pd.read_sql_query(session_query, conn, params=[start_date, end_date])
        
        if sessions_df.empty:
            return {}
        
        # Calculate session durations
        sessions_df['login_time'] = pd.to_datetime(sessions_df['login_time'])
        sessions_df['logout_time'] = pd.to_datetime(sessions_df['logout_time'])
        sessions_df['duration'] = (sessions_df['logout_time'] - sessions_df['login_time']).dt.total_seconds() / 3600  # hours
        
        return {
            'total_sessions': len(sessions_df),
            'unique_users': sessions_df['user_id'].nunique(),
            'average_duration_hours': sessions_df['duration'].mean(),
            'longest_session_hours': sessions_df['duration'].max(),
            'sessions_by_user': sessions_df['user_id'].value_counts().to_dict()
        }
    
    def _generate_detailed_findings(self, audit_df: pd.DataFrame, 
                                  compliance_df: pd.DataFrame) -> List[str]:
        """Generate detailed findings from analysis"""
        findings = []
        
        if not audit_df.empty:
            high_risk_count = len(audit_df[audit_df['risk_level'] == 'high'])
            if high_risk_count > 0:
                findings.append(f"Identified {high_risk_count} high-risk activities requiring attention")
            
            # Check for off-hours activity
            audit_df['hour'] = pd.to_datetime(audit_df['timestamp']).dt.hour
            off_hours = len(audit_df[(audit_df['hour'] < 6) | (audit_df['hour'] > 22)])
            if off_hours > 0:
                findings.append(f"Detected {off_hours} activities outside normal business hours")
        
        if not compliance_df.empty:
            failed_checks = len(compliance_df[compliance_df['check_result'] == 'FAIL'])
            if failed_checks > 0:
                findings.append(f"Found {failed_checks} failed compliance checks requiring remediation")
        
        return findings
    
    def _analyze_user_patterns(self, audit_df: pd.DataFrame, sessions_df: pd.DataFrame) -> Dict[str, Any]:
        """Analyze user behavioral patterns"""
        patterns = {}
        
        if not audit_df.empty:
            audit_df['timestamp'] = pd.to_datetime(audit_df['timestamp'])
            audit_df['hour'] = audit_df['timestamp'].dt.hour
            audit_df['day_of_week'] = audit_df['timestamp'].dt.dayofweek
            
            patterns['most_active_day'] = audit_df['day_of_week'].mode().iloc[0] if not audit_df['day_of_week'].mode().empty else None
            patterns['peak_hour'] = audit_df['hour'].mode().iloc[0] if not audit_df['hour'].mode().empty else None
            patterns['activity_by_hour'] = audit_df['hour'].value_counts().sort_index().to_dict()
        
        if not sessions_df.empty:
            sessions_df['login_time'] = pd.to_datetime(sessions_df['login_time'])
            sessions_df['logout_time'] = pd.to_datetime(sessions_df['logout_time'])
            sessions_df['duration'] = (sessions_df['logout_time'] - sessions_df['login_time']).dt.total_seconds() / 3600
            
            patterns['average_session_duration'] = sessions_df['duration'].mean()
            patterns['total_sessions'] = len(sessions_df)
        
        return patterns
    
    def _analyze_user_behavior(self, audit_df: pd.DataFrame) -> Dict[str, Any]:
        """Analyze user behavior patterns"""
        if audit_df.empty:
            return {}
        
        return {
            'operation_preferences': audit_df['operation_type'].value_counts().to_dict(),
            'entity_access_patterns': audit_df['entity_type'].value_counts().to_dict(),
            'risk_profile': audit_df['risk_level'].value_counts().to_dict()
        }
    
    def _analyze_access_patterns(self, audit_df: pd.DataFrame) -> Dict[str, Any]:
        """Analyze data access patterns"""
        if audit_df.empty:
            return {}
        
        return {
            'entities_accessed': audit_df['entity_id'].nunique(),
            'entity_types_accessed': audit_df['entity_type'].value_counts().to_dict(),
            'access_frequency': audit_df.groupby('entity_id').size().describe().to_dict()
        }
    
    def _identify_risk_indicators(self, audit_df: pd.DataFrame, sessions_df: pd.DataFrame) -> List[str]:
        """Identify risk indicators for the user"""
        indicators = []
        
        if not audit_df.empty:
            high_risk_count = len(audit_df[audit_df['risk_level'] == 'high'])
            if high_risk_count > 0:
                indicators.append(f"{high_risk_count} high-risk activities")
            
            # Check for off-hours activity
            audit_df['hour'] = pd.to_datetime(audit_df['timestamp']).dt.hour
            off_hours = len(audit_df[(audit_df['hour'] < 6) | (audit_df['hour'] > 22)])
            if off_hours > len(audit_df) * 0.1:  # More than 10% off-hours
                indicators.append("Significant off-hours activity")
        
        return indicators
    
    def _compare_with_peers(self, conn: sqlite3.Connection, user_id: int, 
                          user_audit_df: pd.DataFrame, start_date: datetime, 
                          end_date: datetime) -> Dict[str, Any]:
        """Compare user activity with peers in same role/department"""
        # Get user's role and department
        user_query = "SELECT role, department FROM users WHERE id = ?"
        user_info = pd.read_sql_query(user_query, conn, params=[user_id])
        
        if user_info.empty:
            return {}
        
        user_role = user_info['role'].iloc[0]
        user_dept = user_info['department'].iloc[0]
        
        # Get peers' activity
        peers_query = """
            SELECT al.user_id, COUNT(*) as activity_count
            FROM audit_log al
            JOIN users u ON al.user_id = u.id
            WHERE u.role = ? AND u.department = ? AND u.id != ?
            AND al.timestamp BETWEEN ? AND ?
            GROUP BY al.user_id
        """
        peers_activity = pd.read_sql_query(peers_query, conn, 
                                         params=[user_role, user_dept, user_id, start_date, end_date])
        
        if peers_activity.empty:
            return {'comparison': 'no_peers_found'}
        
        user_activity_count = len(user_audit_df)
        peer_avg = peers_activity['activity_count'].mean()
        
        if user_activity_count > peer_avg * 1.5:
            comparison = 'above_average'
        elif user_activity_count < peer_avg * 0.5:
            comparison = 'below_average'
        else:
            comparison = 'average'
        
        return {
            'comparison': comparison,
            'user_activity_count': user_activity_count,
            'peer_average': peer_avg,
            'percentile': (peers_activity['activity_count'] < user_activity_count).mean() * 100
        }
    
    def _calculate_avg_session_duration(self, sessions_df: pd.DataFrame) -> float:
        """Calculate average session duration in hours"""
        if sessions_df.empty:
            return 0
        
        sessions_df['login_time'] = pd.to_datetime(sessions_df['login_time'])
        sessions_df['logout_time'] = pd.to_datetime(sessions_df['logout_time'])
        durations = (sessions_df['logout_time'] - sessions_df['login_time']).dt.total_seconds() / 3600
        
        return durations.mean()
    
    def _generate_user_recommendations(self, risk_indicators: List[str], 
                                     behavior_analysis: Dict[str, Any]) -> List[str]:
        """Generate recommendations for user activity"""
        recommendations = []
        
        if len(risk_indicators) > 2:
            recommendations.append("Enhanced monitoring recommended due to multiple risk indicators")
        
        if "off-hours activity" in ' '.join(risk_indicators).lower():
            recommendations.append("Review off-hours access policies with user")
        
        return recommendations
    
    def _analyze_compliance_by_rule(self, compliance_df: pd.DataFrame) -> Dict[str, Any]:
        """Analyze compliance results by rule"""
        if compliance_df.empty:
            return {}
        
        rule_analysis = compliance_df.groupby('rule_name').agg({
            'check_result': ['count', lambda x: (x == 'PASS').sum(), lambda x: (x == 'FAIL').sum()],
            'severity_level': 'first'
        })
        
        rule_analysis.columns = ['total_checks', 'passed', 'failed', 'severity']
        rule_analysis['pass_rate'] = (rule_analysis['passed'] / rule_analysis['total_checks'] * 100).round(2)
        
        return rule_analysis.to_dict('index')
    
    def _analyze_compliance_trends(self, compliance_df: pd.DataFrame) -> Dict[str, Any]:
        """Analyze compliance trends over time"""
        if compliance_df.empty:
            return {}
        
        compliance_df['check_date'] = pd.to_datetime(compliance_df['check_date'])
        compliance_df['date'] = compliance_df['check_date'].dt.date
        
        daily_compliance = compliance_df.groupby('date').agg({
            'check_result': ['count', lambda x: (x == 'PASS').sum()]
        })
        daily_compliance.columns = ['total_checks', 'passed_checks']
        daily_compliance['pass_rate'] = (daily_compliance['passed_checks'] / daily_compliance['total_checks'] * 100).round(2)
        
        return {
            'daily_trends': daily_compliance.to_dict('index'),
            'overall_trend': self._calculate_trend(daily_compliance['pass_rate'].tolist())
        }
    
    def _calculate_trend(self, values: List[float]) -> str:
        """Calculate trend direction from a list of values"""
        if len(values) < 2:
            return 'insufficient_data'
        
        first_half = values[:len(values)//2]
        second_half = values[len(values)//2:]
        
        first_avg = sum(first_half) / len(first_half)
        second_avg = sum(second_half) / len(second_half)
        
        if second_avg > first_avg * 1.05:
            return 'improving'
        elif second_avg < first_avg * 0.95:
            return 'declining'
        else:
            return 'stable'
    
    def _analyze_failed_checks(self, compliance_df: pd.DataFrame) -> Dict[str, Any]:
        """Analyze failed compliance checks"""
        failed_checks = compliance_df[compliance_df['check_result'] == 'FAIL']
        
        if failed_checks.empty:
            return {'total_failed': 0}
        
        return {
            'total_failed': len(failed_checks),
            'by_severity': failed_checks['severity_level'].value_counts().to_dict(),
            'by_rule': failed_checks['rule_name'].value_counts().to_dict(),
            'remediation_required': len(failed_checks[failed_checks['remediation_required'] == 1])
        }
    
    def _analyze_entity_compliance(self, compliance_df: pd.DataFrame) -> Dict[str, Any]:
        """Analyze compliance by entity"""
        if compliance_df.empty:
            return {}
        
        entity_compliance = compliance_df.groupby(['entity_type', 'entity_id']).agg({
            'check_result': ['count', lambda x: (x == 'FAIL').sum()]
        })
        entity_compliance.columns = ['total_checks', 'failed_checks']
        entity_compliance['failure_rate'] = (entity_compliance['failed_checks'] / entity_compliance['total_checks'] * 100).round(2)
        
        # Find entities with highest failure rates
        worst_entities = entity_compliance[entity_compliance['failed_checks'] > 0].sort_values('failure_rate', ascending=False).head(10)
        
        return {
            'entity_summary': entity_compliance.to_dict('index'),
            'worst_performing_entities': worst_entities.to_dict('index')
        }
    
    def _track_remediation_progress(self, compliance_df: pd.DataFrame) -> Dict[str, Any]:
        """Track remediation progress for failed checks"""
        failed_checks = compliance_df[compliance_df['check_result'] == 'FAIL']
        
        if failed_checks.empty:
            return {'total_requiring_remediation': 0}
        
        return {
            'total_requiring_remediation': len(failed_checks[failed_checks['remediation_required'] == 1]),
            'with_follow_up_scheduled': len(failed_checks[failed_checks['follow_up_date'].notna()]),
            'high_severity_open': len(failed_checks[(failed_checks['severity_level'] == 'high') & 
                                                  (failed_checks['remediation_required'] == 1)])
        }
    
    def _generate_compliance_action_plan(self, failed_analysis: Dict[str, Any], 
                                       rule_analysis: Dict[str, Any]) -> List[str]:
        """Generate compliance action plan"""
        action_plan = []
        
        if failed_analysis.get('total_failed', 0) > 0:
            action_plan.append("Immediate review of all failed compliance checks")
        
        # Focus on worst performing rules
        if rule_analysis:
            worst_rules = [(rule, data['pass_rate']) for rule, data in rule_analysis.items() 
                          if data['pass_rate'] < 80]
            
            for rule, pass_rate in sorted(worst_rules, key=lambda x: x[1])[:3]:
                action_plan.append(f"Improve processes for '{rule}' (current pass rate: {pass_rate:.1f}%)")
        
        return action_plan
    
    def _conduct_transaction_investigation(self, transaction_df: pd.DataFrame, 
                                         audit_df: pd.DataFrame, journal_df: pd.DataFrame,
                                         approvals_df: pd.DataFrame, compliance_df: pd.DataFrame) -> Dict[str, Any]:
        """Conduct comprehensive transaction investigation"""
        investigation = {
            'transaction_risk_level': 'low',
            'unusual_patterns': [],
            'compliance_status': 'compliant',
            'approval_status': 'not_required',
            'data_integrity': 'verified'
        }
        
        # Assess transaction risk
        if not audit_df.empty:
            high_risk_entries = len(audit_df[audit_df['risk_level'] == 'high'])
            if high_risk_entries > 0:
                investigation['transaction_risk_level'] = 'high'
                investigation['unusual_patterns'].append(f"{high_risk_entries} high-risk audit entries")
        
        # Check compliance
        if not compliance_df.empty:
            failed_compliance = len(compliance_df[compliance_df['check_result'] == 'FAIL'])
            if failed_compliance > 0:
                investigation['compliance_status'] = 'non_compliant'
                investigation['unusual_patterns'].append(f"{failed_compliance} failed compliance checks")
        
        # Check approvals
        if not approvals_df.empty:
            investigation['approval_status'] = 'required'
            pending_approvals = len(approvals_df[approvals_df['approval_status'] == 'pending'])
            if pending_approvals > 0:
                investigation['unusual_patterns'].append(f"{pending_approvals} pending approvals")
        
        return investigation
    
    def _reconstruct_transaction_timeline(self, audit_df: pd.DataFrame, 
                                        approvals_df: pd.DataFrame) -> List[Dict[str, Any]]:
        """Reconstruct complete timeline of transaction events"""
        timeline = []
        
        # Add audit events
        for _, audit in audit_df.iterrows():
            timeline.append({
                'timestamp': audit['timestamp'],
                'event_type': 'audit',
                'operation': audit['operation_type'],
                'user': audit['user_name'],
                'details': audit['operation_details'],
                'risk_level': audit['risk_level']
            })
        
        # Add approval events
        for _, approval in approvals_df.iterrows():
            timeline.append({
                'timestamp': approval['created_at'],
                'event_type': 'approval',
                'operation': approval['approval_status'],
                'user': f"Approver ID: {approval['approver_id']}",
                'details': f"Workflow step {approval['workflow_step']}: {approval['approval_status']}",
                'risk_level': 'medium'
            })
        
        # Sort by timestamp
        timeline.sort(key=lambda x: x['timestamp'])
        
        return timeline
    
    def _identify_transaction_red_flags(self, transaction_df: pd.DataFrame, 
                                      audit_df: pd.DataFrame, journal_df: pd.DataFrame,
                                      approvals_df: pd.DataFrame, compliance_df: pd.DataFrame) -> List[str]:
        """Identify red flags in the transaction"""
        red_flags = []
        
        # Check for rapid successive changes
        if not audit_df.empty:
            audit_df['timestamp'] = pd.to_datetime(audit_df['timestamp'])
            audit_df_sorted = audit_df.sort_values('timestamp')
            time_diffs = audit_df_sorted['timestamp'].diff().dt.total_seconds()
            rapid_changes = (time_diffs < 60).sum()  # Less than 1 minute apart
            
            if rapid_changes > 2:
                red_flags.append(f"Rapid successive changes detected ({rapid_changes} instances)")
        
        # Check for high-risk operations
        if not audit_df.empty:
            high_risk_count = len(audit_df[audit_df['risk_level'] == 'high'])
            if high_risk_count > 0:
                red_flags.append(f"High-risk operations performed ({high_risk_count} instances)")
        
        # Check for failed compliance
        if not compliance_df.empty:
            failed_checks = len(compliance_df[compliance_df['check_result'] == 'FAIL'])
            if failed_checks > 0:
                red_flags.append(f"Failed compliance checks ({failed_checks} instances)")
        
        # Check for unusual journal entry patterns
        if not journal_df.empty:
            if journal_df['debit_amount'].sum() != journal_df['credit_amount'].sum():
                red_flags.append("Journal entries do not balance")
        
        return red_flags
    
    def _draw_investigation_conclusions(self, investigation: Dict[str, Any], 
                                      red_flags: List[str]) -> str:
        """Draw conclusions from investigation"""
        if len(red_flags) >= 3:
            return "Multiple red flags identified - transaction requires detailed review"
        elif investigation['compliance_status'] == 'non_compliant':
            return "Compliance violations detected - remediation required"
        elif investigation['transaction_risk_level'] == 'high':
            return "High-risk transaction - enhanced monitoring recommended"
        elif len(red_flags) > 0:
            return "Minor issues identified - standard monitoring sufficient"
        else:
            return "Transaction appears normal - no significant issues detected"
    
    def _generate_investigation_recommendations(self, red_flags: List[str], 
                                              investigation: Dict[str, Any]) -> List[str]:
        """Generate recommendations based on investigation"""
        recommendations = []
        
        if len(red_flags) >= 2:
            recommendations.append("Escalate to senior management for review")
        
        if investigation['compliance_status'] == 'non_compliant':
            recommendations.append("Implement immediate compliance remediation")
        
        if investigation['transaction_risk_level'] == 'high':
            recommendations.append("Enhanced monitoring for similar transactions")
        
        if "rapid successive changes" in ' '.join(red_flags).lower():
            recommendations.append("Review change management procedures")
        
        return recommendations
    
    def _generate_html_report(self, report_data: Dict[str, Any], 
                            visualizations: Dict[str, str]) -> str:
        """Generate HTML report content"""
        html_template = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Audit Trail Report</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; }}
                h1, h2, h3 {{ color: #333; }}
                table {{ border-collapse: collapse; width: 100%; margin: 20px 0; }}
                th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
                th {{ background-color: #f2f2f2; }}
                .metric {{ background-color: #f9f9f9; padding: 10px; margin: 10px 0; border-left: 4px solid #007bff; }}
                .visualization {{ margin: 20px 0; }}
            </style>
        </head>
        <body>
            <h1>Audit Trail Report</h1>
            <div class="metric">
                <h3>Report Information</h3>
                <p><strong>Type:</strong> {report_data.get('report_info', {}).get('report_type', 'Unknown')}</p>
                <p><strong>Generated:</strong> {report_data.get('report_info', {}).get('generated_at', 'Unknown')}</p>
            </div>
            
            {self._generate_summary_section(report_data)}
            {self._generate_visualizations_section(visualizations)}
            {self._generate_details_section(report_data)}
        </body>
        </html>
        """
        
        return html_template
    
    def _generate_summary_section(self, report_data: Dict[str, Any]) -> str:
        """Generate summary section for HTML report"""
        summary_stats = report_data.get('summary_statistics', {})
        
        return f"""
        <div class="metric">
            <h3>Summary Statistics</h3>
            <p><strong>Total Audit Entries:</strong> {summary_stats.get('total_audit_entries', 0)}</p>
            <p><strong>Unique Users:</strong> {summary_stats.get('unique_users', 0)}</p>
            <p><strong>Unique Entities:</strong> {summary_stats.get('unique_entities', 0)}</p>
            <p><strong>Compliance Checks:</strong> {summary_stats.get('compliance_checks', 0)}</p>
        </div>
        """
    
    def _generate_visualizations_section(self, visualizations: Dict[str, str]) -> str:
        """Generate visualizations section for HTML report"""
        if not visualizations:
            return ""
        
        viz_html = "<h2>Visualizations</h2>"
        
        for viz_name, viz_data in visualizations.items():
            viz_html += f"""
            <div class="visualization">
                <h3>{viz_name.replace('_', ' ').title()}</h3>
                <img src="data:image/png;base64,{viz_data}" alt="{viz_name}" style="max-width: 100%;">
            </div>
            """
        
        return viz_html
    
    def _generate_details_section(self, report_data: Dict[str, Any]) -> str:
        """Generate details section for HTML report"""
        if 'audit_entries' not in report_data or not report_data['audit_entries']:
            return "<p>No detailed audit entries to display.</p>"
        
        # Create table of recent audit entries (limit to first 20 for readability)
        entries = report_data['audit_entries'][:20]
        
        table_html = """
        <h2>Recent Audit Entries</h2>
        <table>
            <tr>
                <th>Timestamp</th>
                <th>User</th>
                <th>Operation</th>
                <th>Entity Type</th>
                <th>Risk Level</th>
                <th>Description</th>
            </tr>
        """
        
        for entry in entries:
            table_html += f"""
            <tr>
                <td>{entry.get('timestamp', '')}</td>
                <td>{entry.get('user_name', '')}</td>
                <td>{entry.get('operation_type', '')}</td>
                <td>{entry.get('entity_type', '')}</td>
                <td>{entry.get('risk_level', '')}</td>
                <td>{entry.get('change_summary', '')}</td>
            </tr>
            """
        
        table_html += "</table>"
        
        if len(report_data['audit_entries']) > 20:
            table_html += f"<p><em>Showing first 20 of {len(report_data['audit_entries'])} total entries.</em></p>"
        
        return table_html