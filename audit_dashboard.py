import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
from datetime import datetime, timedelta
import json
from audit_database import AuditDatabase
from audit_analyzer import AuditAnalyzer
from audit_reporter import AuditReporter

class AuditDashboard:
    def __init__(self):
        self.db = AuditDatabase()
        self.analyzer = AuditAnalyzer()
        self.reporter = AuditReporter()
        
    def run(self):
        st.set_page_config(
            page_title="Audit Trail Investigation Dashboard",
            page_icon="🔍",
            layout="wide",
            initial_sidebar_state="expanded"
        )
        
        st.title("🔍 Audit Trail Investigation Dashboard")
        st.markdown("---")
        
        # Sidebar navigation
        with st.sidebar:
            st.header("Navigation")
            page = st.selectbox(
                "Select Page",
                ["Overview", "Transaction Search", "User Activity", "Compliance Monitoring", "Data Lineage", "Reports"]
            )
            
            st.markdown("---")
            st.header("Quick Filters")
            
            # Date range filter
            end_date = datetime.now().date()
            start_date = end_date - timedelta(days=30)
            
            date_range = st.date_input(
                "Date Range",
                value=(start_date, end_date),
                max_value=end_date
            )
            
            # Risk level filter
            risk_levels = st.multiselect(
                "Risk Levels",
                ["low", "medium", "high", "critical"],
                default=["medium", "high", "critical"]
            )
            
            # Entity type filter
            entity_types = st.multiselect(
                "Entity Types",
                ["financial_transaction", "user", "account", "journal_entry", "document"],
                default=["financial_transaction"]
            )
        
        # Main content based on selected page
        if page == "Overview":
            self.show_overview_page(date_range, risk_levels, entity_types)
        elif page == "Transaction Search":
            self.show_transaction_search_page(date_range, risk_levels, entity_types)
        elif page == "User Activity":
            self.show_user_activity_page(date_range, risk_levels)
        elif page == "Compliance Monitoring":
            self.show_compliance_page(date_range, risk_levels)
        elif page == "Data Lineage":
            self.show_data_lineage_page(date_range)
        elif page == "Reports":
            self.show_reports_page(date_range, risk_levels, entity_types)
    
    def show_overview_page(self, date_range, risk_levels, entity_types):
        st.header("📊 Audit Overview")
        
        # Get overview metrics
        start_date, end_date = date_range if len(date_range) == 2 else (date_range[0], date_range[0])
        
        conn = self.db.get_connection()
        
        # Key metrics
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            total_transactions = conn.execute(
                "SELECT COUNT(*) FROM audit_log WHERE date(timestamp) BETWEEN ? AND ?",
                (start_date, end_date)
            ).fetchone()[0]
            st.metric("Total Transactions", f"{total_transactions:,}")
        
        with col2:
            high_risk_count = conn.execute(
                "SELECT COUNT(*) FROM audit_log WHERE risk_level IN ('high', 'critical') AND date(timestamp) BETWEEN ? AND ?",
                (start_date, end_date)
            ).fetchone()[0]
            st.metric("High Risk Events", f"{high_risk_count:,}")
        
        with col3:
            unique_users = conn.execute(
                "SELECT COUNT(DISTINCT user_id) FROM audit_log WHERE date(timestamp) BETWEEN ? AND ?",
                (start_date, end_date)
            ).fetchone()[0]
            st.metric("Active Users", f"{unique_users:,}")
        
        with col4:
            failed_operations = conn.execute(
                "SELECT COUNT(*) FROM audit_log WHERE operation_details LIKE '%failed%' AND date(timestamp) BETWEEN ? AND ?",
                (start_date, end_date)
            ).fetchone()[0]
            st.metric("Failed Operations", f"{failed_operations:,}")
        
        # Activity timeline
        st.subheader("🕐 Activity Timeline")
        
        timeline_data = conn.execute("""
            SELECT date(timestamp) as date, 
                   COUNT(*) as total_events,
                   SUM(CASE WHEN risk_level IN ('high', 'critical') THEN 1 ELSE 0 END) as high_risk_events
            FROM audit_log 
            WHERE date(timestamp) BETWEEN ? AND ?
            GROUP BY date(timestamp)
            ORDER BY date
        """, (start_date, end_date)).fetchall()
        
        if timeline_data:
            df_timeline = pd.DataFrame(timeline_data, columns=['Date', 'Total Events', 'High Risk Events'])
            df_timeline['Date'] = pd.to_datetime(df_timeline['Date'])
            
            fig = px.line(df_timeline, x='Date', y=['Total Events', 'High Risk Events'],
                         title="Daily Activity Timeline")
            st.plotly_chart(fig, use_container_width=True)
        
        # Risk distribution
        col1, col2 = st.columns(2)
        
        with col1:
            st.subheader("⚠️ Risk Level Distribution")
            risk_data = conn.execute("""
                SELECT risk_level, COUNT(*) as count
                FROM audit_log 
                WHERE date(timestamp) BETWEEN ? AND ?
                GROUP BY risk_level
            """, (start_date, end_date)).fetchall()
            
            if risk_data:
                df_risk = pd.DataFrame(risk_data, columns=['Risk Level', 'Count'])
                fig = px.pie(df_risk, values='Count', names='Risk Level',
                           color_discrete_map={'low': '#90EE90', 'medium': '#FFD700', 'high': '#FF6347', 'critical': '#8B0000'})
                st.plotly_chart(fig, use_container_width=True)
        
        with col2:
            st.subheader("🔄 Operation Types")
            operation_data = conn.execute("""
                SELECT operation_type, COUNT(*) as count
                FROM audit_log 
                WHERE date(timestamp) BETWEEN ? AND ?
                GROUP BY operation_type
                ORDER BY count DESC
                LIMIT 10
            """, (start_date, end_date)).fetchall()
            
            if operation_data:
                df_ops = pd.DataFrame(operation_data, columns=['Operation Type', 'Count'])
                fig = px.bar(df_ops, x='Count', y='Operation Type', orientation='h')
                st.plotly_chart(fig, use_container_width=True)
        
        conn.close()
    
    def show_transaction_search_page(self, date_range, risk_levels, entity_types):
        st.header("🔍 Transaction Search & Investigation")
        
        # Search interface
        col1, col2 = st.columns([3, 1])
        
        with col1:
            search_term = st.text_input("Search transactions (ID, description, user, etc.)")
        
        with col2:
            search_button = st.button("Search", type="primary")
        
        # Advanced filters
        with st.expander("Advanced Filters"):
            col1, col2, col3 = st.columns(3)
            
            with col1:
                operation_types = st.multiselect(
                    "Operation Types",
                    ["CREATE", "UPDATE", "DELETE", "LOGIN", "LOGOUT", "APPROVE", "REJECT"]
                )
            
            with col2:
                user_filter = st.text_input("User ID/Name")
            
            with col3:
                amount_range = st.slider("Transaction Amount Range", 0, 1000000, (0, 1000000))
        
        # Search results
        if search_button or search_term:
            conn = self.db.get_connection()
            
            # Build search query
            where_conditions = []
            params = []
            
            if search_term:
                where_conditions.append("(operation_details LIKE ? OR entity_id LIKE ? OR user_id LIKE ?)")
                params.extend([f"%{search_term}%", f"%{search_term}%", f"%{search_term}%"])
            
            if risk_levels:
                placeholders = ','.join(['?' for _ in risk_levels])
                where_conditions.append(f"risk_level IN ({placeholders})")
                params.extend(risk_levels)
            
            if operation_types:
                placeholders = ','.join(['?' for _ in operation_types])
                where_conditions.append(f"operation_type IN ({placeholders})")
                params.extend(operation_types)
            
            if user_filter:
                where_conditions.append("user_id LIKE ?")
                params.append(f"%{user_filter}%")
            
            where_clause = " AND ".join(where_conditions) if where_conditions else "1=1"
            
            query = f"""
                SELECT audit_id, timestamp, operation_type, entity_type, entity_id, 
                       user_id, operation_details, risk_level
                FROM audit_log 
                WHERE {where_clause}
                ORDER BY timestamp DESC
                LIMIT 1000
            """
            
            results = conn.execute(query, params).fetchall()
            
            if results:
                df_results = pd.DataFrame(results, columns=[
                    'Audit ID', 'Timestamp', 'Operation', 'Entity Type', 
                    'Entity ID', 'User ID', 'Details', 'Risk Level'
                ])
                
                st.subheader(f"Search Results ({len(results)} transactions)")
                
                # Interactive table with drill-down
                selected_rows = st.dataframe(
                    df_results,
                    use_container_width=True,
                    hide_index=True,
                    on_select="rerun",
                    selection_mode="single-row"
                )
                
                # Drill-down investigation
                if selected_rows and 'selection' in selected_rows and selected_rows['selection']['rows']:
                    selected_idx = selected_rows['selection']['rows'][0]
                    selected_audit_id = df_results.iloc[selected_idx]['Audit ID']
                    
                    st.subheader("🔬 Detailed Investigation")
                    
                    # Get detailed audit record
                    audit_details = conn.execute("""
                        SELECT * FROM audit_log WHERE audit_id = ?
                    """, (selected_audit_id,)).fetchone()
                    
                    if audit_details:
                        col1, col2 = st.columns(2)
                        
                        with col1:
                            st.write("**Audit Details:**")
                            st.json({
                                "Audit ID": audit_details[0],
                                "Timestamp": audit_details[1],
                                "Operation Type": audit_details[2],
                                "Entity Type": audit_details[3],
                                "Entity ID": audit_details[4],
                                "User ID": audit_details[5],
                                "Operation Details": audit_details[6],
                                "Risk Level": audit_details[7]
                            })
                        
                        with col2:
                            # Get related transactions
                            entity_id = audit_details[4]
                            user_id = audit_details[5]
                            
                            st.write("**Related Transactions:**")
                            related_query = """
                                SELECT audit_id, timestamp, operation_type, operation_details
                                FROM audit_log 
                                WHERE (entity_id = ? OR user_id = ?) AND audit_id != ?
                                ORDER BY timestamp DESC
                                LIMIT 10
                            """
                            related_transactions = conn.execute(related_query, (entity_id, user_id, selected_audit_id)).fetchall()
                            
                            if related_transactions:
                                df_related = pd.DataFrame(related_transactions, columns=[
                                    'Audit ID', 'Timestamp', 'Operation', 'Details'
                                ])
                                st.dataframe(df_related, use_container_width=True, hide_index=True)
                            else:
                                st.info("No related transactions found")
                        
                        # Data lineage visualization
                        st.write("**Data Lineage:**")
                        lineage_data = self.analyzer.get_data_lineage(entity_id, entity_type=audit_details[3])
                        
                        if lineage_data:
                            # Create a simple lineage visualization
                            lineage_df = pd.DataFrame(lineage_data)
                            if not lineage_df.empty:
                                fig = px.timeline(
                                    lineage_df, 
                                    x_start="timestamp", 
                                    x_end="timestamp",
                                    y="operation_type",
                                    title="Data Lineage Timeline"
                                )
                                st.plotly_chart(fig, use_container_width=True)
                        else:
                            st.info("No data lineage information available")
            
            else:
                st.info("No transactions found matching your search criteria")
            
            conn.close()
    
    def show_user_activity_page(self, date_range, risk_levels):
        st.header("👤 User Activity Analysis")
        
        # User selection
        conn = self.db.get_connection()
        
        users_data = conn.execute("""
            SELECT DISTINCT user_id 
            FROM audit_log 
            ORDER BY user_id
        """).fetchall()
        
        user_options = ["All Users"] + [user[0] for user in users_data]
        selected_user = st.selectbox("Select User", user_options)
        
        start_date, end_date = date_range if len(date_range) == 2 else (date_range[0], date_range[0])
        
        # User activity summary
        if selected_user == "All Users":
            user_activity = conn.execute("""
                SELECT user_id, 
                       COUNT(*) as total_actions,
                       SUM(CASE WHEN risk_level IN ('high', 'critical') THEN 1 ELSE 0 END) as high_risk_actions,
                       MAX(timestamp) as last_activity
                FROM audit_log 
                WHERE date(timestamp) BETWEEN ? AND ?
                GROUP BY user_id
                ORDER BY total_actions DESC
            """, (start_date, end_date)).fetchall()
            
            if user_activity:
                df_activity = pd.DataFrame(user_activity, columns=[
                    'User ID', 'Total Actions', 'High Risk Actions', 'Last Activity'
                ])
                
                st.subheader("📈 User Activity Summary")
                st.dataframe(df_activity, use_container_width=True, hide_index=True)
                
                # Activity distribution chart
                fig = px.bar(df_activity.head(20), x='User ID', y='Total Actions',
                           title="Top 20 Most Active Users")
                fig.update_xaxis(tickangle=45)
                st.plotly_chart(fig, use_container_width=True)
        
        else:
            # Individual user analysis
            user_details = self.analyzer.get_user_activity_summary(selected_user, start_date, end_date)
            
            if user_details:
                col1, col2, col3, col4 = st.columns(4)
                
                with col1:
                    st.metric("Total Actions", user_details.get('total_actions', 0))
                
                with col2:
                    st.metric("High Risk Actions", user_details.get('high_risk_actions', 0))
                
                with col3:
                    st.metric("Login Sessions", user_details.get('login_sessions', 0))
                
                with col4:
                    st.metric("Failed Operations", user_details.get('failed_operations', 0))
                
                # User activity timeline
                st.subheader(f"📅 Activity Timeline for {selected_user}")
                
                timeline_data = conn.execute("""
                    SELECT date(timestamp) as date, 
                           COUNT(*) as actions,
                           operation_type
                    FROM audit_log 
                    WHERE user_id = ? AND date(timestamp) BETWEEN ? AND ?
                    GROUP BY date(timestamp), operation_type
                    ORDER BY date
                """, (selected_user, start_date, end_date)).fetchall()
                
                if timeline_data:
                    df_timeline = pd.DataFrame(timeline_data, columns=['Date', 'Actions', 'Operation Type'])
                    df_timeline['Date'] = pd.to_datetime(df_timeline['Date'])
                    
                    fig = px.line(df_timeline, x='Date', y='Actions', color='Operation Type',
                                title=f"Daily Activity for {selected_user}")
                    st.plotly_chart(fig, use_container_width=True)
                
                # Recent actions
                st.subheader("🕐 Recent Actions")
                recent_actions = conn.execute("""
                    SELECT timestamp, operation_type, entity_type, entity_id, 
                           operation_details, risk_level
                    FROM audit_log 
                    WHERE user_id = ? AND date(timestamp) BETWEEN ? AND ?
                    ORDER BY timestamp DESC
                    LIMIT 50
                """, (selected_user, start_date, end_date)).fetchall()
                
                if recent_actions:
                    df_recent = pd.DataFrame(recent_actions, columns=[
                        'Timestamp', 'Operation', 'Entity Type', 'Entity ID', 'Details', 'Risk Level'
                    ])
                    st.dataframe(df_recent, use_container_width=True, hide_index=True)
            else:
                st.info(f"No activity found for user {selected_user} in the selected date range")
        
        conn.close()
    
    def show_compliance_page(self, date_range, risk_levels):
        st.header("📋 Compliance Monitoring")
        
        conn = self.db.get_connection()
        start_date, end_date = date_range if len(date_range) == 2 else (date_range[0], date_range[0])
        
        # Compliance overview
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            total_checks = conn.execute("""
                SELECT COUNT(*) FROM compliance_checks 
                WHERE date(check_timestamp) BETWEEN ? AND ?
            """, (start_date, end_date)).fetchone()[0]
            st.metric("Compliance Checks", f"{total_checks:,}")
        
        with col2:
            failed_checks = conn.execute("""
                SELECT COUNT(*) FROM compliance_checks 
                WHERE check_status = 'FAILED' AND date(check_timestamp) BETWEEN ? AND ?
            """, (start_date, end_date)).fetchone()[0]
            st.metric("Failed Checks", f"{failed_checks:,}")
        
        with col3:
            policy_violations = conn.execute("""
                SELECT COUNT(*) FROM audit_log 
                WHERE compliance_flags IS NOT NULL AND compliance_flags != '[]' 
                AND date(timestamp) BETWEEN ? AND ?
            """, (start_date, end_date)).fetchone()[0]
            st.metric("Policy Violations", f"{policy_violations:,}")
        
        with col4:
            compliance_rate = ((total_checks - failed_checks) / total_checks * 100) if total_checks > 0 else 100
            st.metric("Compliance Rate", f"{compliance_rate:.1f}%")
        
        # Compliance trends
        st.subheader("📈 Compliance Trends")
        
        compliance_data = conn.execute("""
            SELECT date(check_timestamp) as date,
                   COUNT(*) as total_checks,
                   SUM(CASE WHEN check_status = 'PASSED' THEN 1 ELSE 0 END) as passed_checks,
                   SUM(CASE WHEN check_status = 'FAILED' THEN 1 ELSE 0 END) as failed_checks
            FROM compliance_checks
            WHERE date(check_timestamp) BETWEEN ? AND ?
            GROUP BY date(check_timestamp)
            ORDER BY date
        """, (start_date, end_date)).fetchall()
        
        if compliance_data:
            df_compliance = pd.DataFrame(compliance_data, columns=[
                'Date', 'Total Checks', 'Passed Checks', 'Failed Checks'
            ])
            df_compliance['Date'] = pd.to_datetime(df_compliance['Date'])
            df_compliance['Compliance Rate'] = (df_compliance['Passed Checks'] / df_compliance['Total Checks'] * 100)
            
            fig = make_subplots(specs=[[{"secondary_y": True}]])
            
            fig.add_trace(
                go.Bar(x=df_compliance['Date'], y=df_compliance['Failed Checks'], name="Failed Checks"),
                secondary_y=False,
            )
            
            fig.add_trace(
                go.Scatter(x=df_compliance['Date'], y=df_compliance['Compliance Rate'], 
                          mode='lines+markers', name="Compliance Rate %"),
                secondary_y=True,
            )
            
            fig.update_xaxes(title_text="Date")
            fig.update_yaxes(title_text="Failed Checks", secondary_y=False)
            fig.update_yaxes(title_text="Compliance Rate %", secondary_y=True)
            
            st.plotly_chart(fig, use_container_width=True)
        
        # Policy violations details
        st.subheader("⚠️ Policy Violations")
        
        violations_data = conn.execute("""
            SELECT audit_id, timestamp, operation_type, entity_type, entity_id, 
                   user_id, compliance_flags, risk_level
            FROM audit_log 
            WHERE compliance_flags IS NOT NULL AND compliance_flags != '[]'
            AND date(timestamp) BETWEEN ? AND ?
            ORDER BY timestamp DESC
            LIMIT 100
        """, (start_date, end_date)).fetchall()
        
        if violations_data:
            df_violations = pd.DataFrame(violations_data, columns=[
                'Audit ID', 'Timestamp', 'Operation', 'Entity Type', 'Entity ID',
                'User ID', 'Compliance Flags', 'Risk Level'
            ])
            st.dataframe(df_violations, use_container_width=True, hide_index=True)
        else:
            st.success("No policy violations found in the selected period")
        
        conn.close()
    
    def show_data_lineage_page(self, date_range):
        st.header("🔗 Data Lineage Tracking")
        
        # Entity selection
        entity_id = st.text_input("Enter Entity ID to trace lineage")
        entity_type = st.selectbox(
            "Entity Type",
            ["financial_transaction", "user", "account", "journal_entry", "document"]
        )
        
        if entity_id:
            lineage_data = self.analyzer.get_data_lineage(entity_id, entity_type)
            
            if lineage_data:
                st.subheader(f"📊 Data Lineage for {entity_type}: {entity_id}")
                
                # Convert to DataFrame for visualization
                df_lineage = pd.DataFrame(lineage_data)
                
                if not df_lineage.empty:
                    # Timeline visualization
                    fig = px.timeline(
                        df_lineage,
                        x_start="timestamp",
                        x_end="timestamp", 
                        y="operation_type",
                        color="risk_level",
                        title="Data Lineage Timeline",
                        color_discrete_map={
                            'low': '#90EE90',
                            'medium': '#FFD700', 
                            'high': '#FF6347',
                            'critical': '#8B0000'
                        }
                    )
                    st.plotly_chart(fig, use_container_width=True)
                    
                    # Detailed lineage table
                    st.subheader("📋 Detailed Lineage Records")
                    st.dataframe(df_lineage, use_container_width=True, hide_index=True)
                    
                    # Impact analysis
                    impact_analysis = self.analyzer.analyze_entity_impact(entity_id, entity_type)
                    
                    if impact_analysis:
                        st.subheader("💥 Impact Analysis")
                        
                        col1, col2 = st.columns(2)
                        
                        with col1:
                            st.write("**Upstream Dependencies:**")
                            if impact_analysis.get('upstream_entities'):
                                for entity in impact_analysis['upstream_entities']:
                                    st.write(f"- {entity}")
                            else:
                                st.info("No upstream dependencies found")
                        
                        with col2:
                            st.write("**Downstream Impact:**")
                            if impact_analysis.get('downstream_entities'):
                                for entity in impact_analysis['downstream_entities']:
                                    st.write(f"- {entity}")
                            else:
                                st.info("No downstream impact found")
            else:
                st.info(f"No lineage data found for {entity_type}: {entity_id}")
    
    def show_reports_page(self, date_range, risk_levels, entity_types):
        st.header("📄 Audit Reports")
        
        start_date, end_date = date_range if len(date_range) == 2 else (date_range[0], date_range[0])
        
        # Report type selection
        report_type = st.selectbox(
            "Select Report Type",
            ["Executive Summary", "Detailed Audit Report", "User Activity Report", 
             "Compliance Report", "Transaction Investigation Report"]
        )
        
        # Report parameters
        col1, col2 = st.columns(2)
        
        with col1:
            if report_type in ["User Activity Report", "Transaction Investigation Report"]:
                user_id = st.text_input("User ID (optional)")
            else:
                user_id = None
        
        with col2:
            if report_type == "Transaction Investigation Report":
                transaction_id = st.text_input("Transaction ID")
            else:
                transaction_id = None
        
        # Generate report button
        if st.button("Generate Report", type="primary"):
            with st.spinner("Generating report..."):
                try:
                    if report_type == "Executive Summary":
                        report_data = self.reporter.generate_executive_summary(start_date, end_date)
                    elif report_type == "Detailed Audit Report":
                        report_data = self.reporter.generate_detailed_audit_report(start_date, end_date)
                    elif report_type == "User Activity Report":
                        report_data = self.reporter.generate_user_activity_report(user_id, start_date, end_date)
                    elif report_type == "Compliance Report":
                        report_data = self.reporter.generate_compliance_report(start_date, end_date)
                    elif report_type == "Transaction Investigation Report" and transaction_id:
                        report_data = self.reporter.generate_transaction_investigation_report(transaction_id)
                    else:
                        st.error("Please provide all required parameters for the selected report type")
                        return
                    
                    if report_data:
                        # Display report summary
                        st.subheader(f"📊 {report_type}")
                        
                        # Key metrics
                        if 'summary' in report_data:
                            summary = report_data['summary']
                            
                            col1, col2, col3, col4 = st.columns(4)
                            
                            with col1:
                                st.metric("Total Records", summary.get('total_records', 0))
                            
                            with col2:
                                st.metric("High Risk Events", summary.get('high_risk_events', 0))
                            
                            with col3:
                                st.metric("Unique Users", summary.get('unique_users', 0))
                            
                            with col4:
                                st.metric("Compliance Issues", summary.get('compliance_issues', 0))
                        
                        # Detailed data
                        if 'data' in report_data and report_data['data']:
                            st.subheader("📋 Detailed Data")
                            
                            # Convert to DataFrame for display
                            df_report = pd.DataFrame(report_data['data'])
                            st.dataframe(df_report, use_container_width=True, hide_index=True)
                        
                        # Export options
                        st.subheader("💾 Export Options")
                        
                        col1, col2 = st.columns(2)
                        
                        with col1:
                            if st.button("Export to CSV"):
                                csv_data = self.reporter.export_to_csv(report_data)
                                st.download_button(
                                    label="Download CSV",
                                    data=csv_data,
                                    file_name=f"{report_type.lower().replace(' ', '_')}_{start_date}_{end_date}.csv",
                                    mime="text/csv"
                                )
                        
                        with col2:
                            if st.button("Export to HTML"):
                                html_data = self.reporter.export_to_html(report_data, report_type)
                                st.download_button(
                                    label="Download HTML",
                                    data=html_data,
                                    file_name=f"{report_type.lower().replace(' ', '_')}_{start_date}_{end_date}.html",
                                    mime="text/html"
                                )
                        
                        # Report insights
                        if 'insights' in report_data:
                            st.subheader("💡 Key Insights")
                            for insight in report_data['insights']:
                                st.info(insight)
                    
                    else:
                        st.error("Failed to generate report. Please check your parameters and try again.")
                
                except Exception as e:
                    st.error(f"Error generating report: {str(e)}")

def main():
    dashboard = AuditDashboard()
    dashboard.run()

if __name__ == "__main__":
    main()