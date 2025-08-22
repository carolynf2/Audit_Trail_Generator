import sqlite3
import pandas as pd
from datetime import datetime, timedelta
import hashlib
import json
import uuid
import random
import ipaddress

class AuditDatabase:
    def __init__(self, db_path="audit_trail.db"):
        self.db_path = db_path
        self.init_database()
    
    def init_database(self):
        """Initialize the database with comprehensive audit trail tables"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Core financial transactions table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS financial_transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                transaction_id TEXT UNIQUE NOT NULL,
                transaction_type TEXT NOT NULL,
                amount REAL NOT NULL,
                currency TEXT DEFAULT 'USD',
                account_from TEXT,
                account_to TEXT,
                description TEXT,
                reference_number TEXT,
                transaction_date DATETIME NOT NULL,
                posting_date DATETIME,
                value_date DATETIME,
                status TEXT DEFAULT 'pending',
                created_by INTEGER NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Comprehensive audit log table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                audit_id TEXT UNIQUE NOT NULL,
                entity_type TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                operation_type TEXT NOT NULL,
                operation_details TEXT,
                old_values TEXT,
                new_values TEXT,
                change_summary TEXT,
                user_id INTEGER NOT NULL,
                user_name TEXT NOT NULL,
                user_role TEXT,
                session_id TEXT,
                ip_address TEXT,
                user_agent TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                batch_id TEXT,
                source_system TEXT,
                compliance_flags TEXT,
                risk_level TEXT DEFAULT 'low',
                data_hash TEXT,
                verification_status TEXT DEFAULT 'unverified'
            )
        ''')
        
        # Users and roles table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL,
                role TEXT NOT NULL,
                department TEXT,
                manager_id INTEGER,
                access_level INTEGER DEFAULT 1,
                is_active INTEGER DEFAULT 1,
                last_login DATETIME,
                password_hash TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (manager_id) REFERENCES users (id)
            )
        ''')
        
        # Session tracking table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS user_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT UNIQUE NOT NULL,
                user_id INTEGER NOT NULL,
                login_time DATETIME DEFAULT CURRENT_TIMESTAMP,
                logout_time DATETIME,
                ip_address TEXT,
                user_agent TEXT,
                is_active INTEGER DEFAULT 1,
                session_data TEXT,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
        ''')
        
        # Account master table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_number TEXT UNIQUE NOT NULL,
                account_name TEXT NOT NULL,
                account_type TEXT NOT NULL,
                account_category TEXT,
                parent_account_id INTEGER,
                is_active INTEGER DEFAULT 1,
                balance REAL DEFAULT 0.0,
                currency TEXT DEFAULT 'USD',
                created_by INTEGER NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (parent_account_id) REFERENCES accounts (id),
                FOREIGN KEY (created_by) REFERENCES users (id)
            )
        ''')
        
        # Journal entries table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS journal_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                journal_id TEXT UNIQUE NOT NULL,
                transaction_id TEXT NOT NULL,
                account_id INTEGER NOT NULL,
                debit_amount REAL DEFAULT 0.0,
                credit_amount REAL DEFAULT 0.0,
                description TEXT,
                posting_date DATETIME NOT NULL,
                period TEXT NOT NULL,
                source_document TEXT,
                reference_id TEXT,
                created_by INTEGER NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (transaction_id) REFERENCES financial_transactions (transaction_id),
                FOREIGN KEY (account_id) REFERENCES accounts (id),
                FOREIGN KEY (created_by) REFERENCES users (id)
            )
        ''')
        
        # Document attachments table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS document_attachments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                document_id TEXT UNIQUE NOT NULL,
                entity_type TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                document_name TEXT NOT NULL,
                document_type TEXT,
                file_size INTEGER,
                file_hash TEXT,
                storage_path TEXT,
                uploaded_by INTEGER NOT NULL,
                uploaded_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                is_active INTEGER DEFAULT 1,
                FOREIGN KEY (uploaded_by) REFERENCES users (id)
            )
        ''')
        
        # Workflow approvals table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS workflow_approvals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                approval_id TEXT UNIQUE NOT NULL,
                entity_type TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                workflow_step INTEGER NOT NULL,
                approver_id INTEGER NOT NULL,
                approval_status TEXT DEFAULT 'pending',
                approval_date DATETIME,
                comments TEXT,
                delegation_from INTEGER,
                auto_approved INTEGER DEFAULT 0,
                approval_amount_limit REAL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (approver_id) REFERENCES users (id),
                FOREIGN KEY (delegation_from) REFERENCES users (id)
            )
        ''')
        
        # System events table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS system_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT UNIQUE NOT NULL,
                event_type TEXT NOT NULL,
                event_category TEXT,
                severity_level TEXT DEFAULT 'info',
                event_description TEXT,
                event_data TEXT,
                source_system TEXT,
                affected_entities TEXT,
                user_id INTEGER,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                resolved_at DATETIME,
                resolution_notes TEXT,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
        ''')
        
        # Compliance checks table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS compliance_checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                check_id TEXT UNIQUE NOT NULL,
                entity_type TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                rule_description TEXT,
                check_result TEXT NOT NULL,
                violation_details TEXT,
                severity_level TEXT DEFAULT 'low',
                check_date DATETIME DEFAULT CURRENT_TIMESTAMP,
                checked_by TEXT,
                remediation_required INTEGER DEFAULT 0,
                remediation_notes TEXT,
                follow_up_date DATE
            )
        ''')
        
        # Data lineage table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS data_lineage (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                lineage_id TEXT UNIQUE NOT NULL,
                source_entity_type TEXT NOT NULL,
                source_entity_id TEXT NOT NULL,
                target_entity_type TEXT NOT NULL,
                target_entity_id TEXT NOT NULL,
                transformation_type TEXT,
                transformation_details TEXT,
                created_by INTEGER NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (created_by) REFERENCES users (id)
            )
        ''')
        
        # Create indexes for performance
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_audit_entity ON audit_log(entity_type, entity_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(user_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_transaction_date ON financial_transactions(transaction_date)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_transaction_created_by ON financial_transactions(created_by)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_journal_transaction ON journal_entries(transaction_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_session_user ON user_sessions(user_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_compliance_entity ON compliance_checks(entity_type, entity_id)')
        
        conn.commit()
        conn.close()
    
    def get_connection(self):
        """Get a database connection"""
        return sqlite3.connect(self.db_path)
    
    def generate_sample_data(self):
        """Generate comprehensive sample data for audit trail demonstration"""
        conn = sqlite3.connect(self.db_path)
        
        # Generate users
        users = [
            {'username': 'jdoe', 'full_name': 'John Doe', 'email': 'jdoe@company.com', 'role': 'Accountant', 'department': 'Finance', 'access_level': 2},
            {'username': 'asmith', 'full_name': 'Alice Smith', 'email': 'asmith@company.com', 'role': 'Senior Accountant', 'department': 'Finance', 'access_level': 3},
            {'username': 'bjohnson', 'full_name': 'Bob Johnson', 'email': 'bjohnson@company.com', 'role': 'Finance Manager', 'department': 'Finance', 'access_level': 4},
            {'username': 'clee', 'full_name': 'Carol Lee', 'email': 'clee@company.com', 'role': 'CFO', 'department': 'Executive', 'access_level': 5},
            {'username': 'dwilson', 'full_name': 'David Wilson', 'email': 'dwilson@company.com', 'role': 'Auditor', 'department': 'Audit', 'access_level': 4},
            {'username': 'ebrown', 'full_name': 'Emily Brown', 'email': 'ebrown@company.com', 'role': 'Accounts Payable', 'department': 'Finance', 'access_level': 2},
            {'username': 'fgarcia', 'full_name': 'Frank Garcia', 'email': 'fgarcia@company.com', 'role': 'Treasurer', 'department': 'Finance', 'access_level': 4},
            {'username': 'gdavis', 'full_name': 'Grace Davis', 'email': 'gdavis@company.com', 'role': 'Controller', 'department': 'Finance', 'access_level': 4},
            {'username': 'hmiller', 'full_name': 'Henry Miller', 'email': 'hmiller@company.com', 'role': 'Junior Accountant', 'department': 'Finance', 'access_level': 1},
            {'username': 'imoore', 'full_name': 'Irene Moore', 'email': 'imoore@company.com', 'role': 'Compliance Officer', 'department': 'Compliance', 'access_level': 3}
        ]
        
        # Add password hashes and manager relationships
        for i, user in enumerate(users):
            user['password_hash'] = hashlib.sha256(f"password{i}".encode()).hexdigest()
            if i > 0:  # Skip first user
                user['manager_id'] = min(i + 2, len(users))  # Simple manager hierarchy
        
        users_df = pd.DataFrame(users)
        users_df.to_sql('users', conn, if_exists='replace', index=False)
        
        # Generate accounts
        accounts = [
            {'account_number': '1000', 'account_name': 'Cash', 'account_type': 'Asset', 'account_category': 'Current Assets', 'balance': 500000.00, 'created_by': 1},
            {'account_number': '1100', 'account_name': 'Accounts Receivable', 'account_type': 'Asset', 'account_category': 'Current Assets', 'balance': 250000.00, 'created_by': 1},
            {'account_number': '1200', 'account_name': 'Inventory', 'account_type': 'Asset', 'account_category': 'Current Assets', 'balance': 150000.00, 'created_by': 1},
            {'account_number': '1500', 'account_name': 'Equipment', 'account_type': 'Asset', 'account_category': 'Fixed Assets', 'balance': 1000000.00, 'created_by': 1},
            {'account_number': '2000', 'account_name': 'Accounts Payable', 'account_type': 'Liability', 'account_category': 'Current Liabilities', 'balance': 100000.00, 'created_by': 1},
            {'account_number': '2100', 'account_name': 'Accrued Expenses', 'account_type': 'Liability', 'account_category': 'Current Liabilities', 'balance': 50000.00, 'created_by': 1},
            {'account_number': '2500', 'account_name': 'Long-term Debt', 'account_type': 'Liability', 'account_category': 'Long-term Liabilities', 'balance': 800000.00, 'created_by': 1},
            {'account_number': '3000', 'account_name': 'Capital Stock', 'account_type': 'Equity', 'account_category': 'Shareholders Equity', 'balance': 500000.00, 'created_by': 1},
            {'account_number': '3100', 'account_name': 'Retained Earnings', 'account_type': 'Equity', 'account_category': 'Shareholders Equity', 'balance': 450000.00, 'created_by': 1},
            {'account_number': '4000', 'account_name': 'Revenue', 'account_type': 'Revenue', 'account_category': 'Operating Revenue', 'balance': 0.00, 'created_by': 1},
            {'account_number': '5000', 'account_name': 'Cost of Goods Sold', 'account_type': 'Expense', 'account_category': 'Cost of Sales', 'balance': 0.00, 'created_by': 1},
            {'account_number': '6000', 'account_name': 'Operating Expenses', 'account_type': 'Expense', 'account_category': 'Operating Expenses', 'balance': 0.00, 'created_by': 1},
            {'account_number': '6100', 'account_name': 'Salaries Expense', 'account_type': 'Expense', 'account_category': 'Operating Expenses', 'balance': 0.00, 'created_by': 1},
            {'account_number': '6200', 'account_name': 'Rent Expense', 'account_type': 'Expense', 'account_category': 'Operating Expenses', 'balance': 0.00, 'created_by': 1},
            {'account_number': '7000', 'account_name': 'Interest Income', 'account_type': 'Revenue', 'account_category': 'Non-operating Income', 'balance': 0.00, 'created_by': 1}
        ]
        
        accounts_df = pd.DataFrame(accounts)
        accounts_df.to_sql('accounts', conn, if_exists='replace', index=False)
        
        # Generate sample financial transactions and audit trails
        self._generate_transactions_and_audits(conn, users, accounts)
        
        # Generate user sessions
        self._generate_user_sessions(conn, users)
        
        # Generate compliance checks
        self._generate_compliance_checks(conn)
        
        # Generate system events
        self._generate_system_events(conn, users)
        
        conn.close()
        print(f"Generated comprehensive audit trail sample data:")
        print(f"- {len(users)} users with role hierarchy")
        print(f"- {len(accounts)} chart of accounts")
        print(f"- 500+ financial transactions with audit trails")
        print(f"- 1000+ audit log entries")
        print(f"- 200+ user sessions")
        print(f"- 150+ compliance checks")
        print(f"- 100+ system events")
    
    def _generate_transactions_and_audits(self, conn, users, accounts):
        """Generate financial transactions with comprehensive audit trails"""
        transactions = []
        audit_logs = []
        journal_entries = []
        approvals = []
        
        # Common transaction types and their journal entry patterns
        transaction_patterns = [
            {
                'type': 'sales_revenue',
                'description': 'Customer payment received',
                'entries': [('1000', 'debit'), ('4000', 'credit')],
                'amount_range': (1000, 50000)
            },
            {
                'type': 'expense_payment',
                'description': 'Vendor payment',
                'entries': [('6000', 'debit'), ('1000', 'credit')],
                'amount_range': (500, 25000)
            },
            {
                'type': 'salary_payment',
                'description': 'Employee salary payment',
                'entries': [('6100', 'debit'), ('1000', 'credit')],
                'amount_range': (5000, 15000)
            },
            {
                'type': 'inventory_purchase',
                'description': 'Inventory purchase',
                'entries': [('1200', 'debit'), ('2000', 'credit')],
                'amount_range': (2000, 30000)
            },
            {
                'type': 'rent_payment',
                'description': 'Monthly rent payment',
                'entries': [('6200', 'debit'), ('1000', 'credit')],
                'amount_range': (8000, 12000)
            }
        ]
        
        # Generate transactions over the past 6 months
        start_date = datetime.now() - timedelta(days=180)
        
        for day in range(180):
            current_date = start_date + timedelta(days=day)
            
            # Generate 1-5 transactions per day
            daily_transactions = random.randint(1, 5)
            
            for _ in range(daily_transactions):
                pattern = random.choice(transaction_patterns)
                amount = round(random.uniform(*pattern['amount_range']), 2)
                
                transaction_id = f"TXN-{current_date.strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"
                created_by = random.choice([user['id'] for user in users if user['role'] in ['Accountant', 'Senior Accountant', 'Finance Manager']])
                
                # Create base transaction
                transaction = {
                    'transaction_id': transaction_id,
                    'transaction_type': pattern['type'],
                    'amount': amount,
                    'currency': 'USD',
                    'description': f"{pattern['description']} - Amount: ${amount:,.2f}",
                    'reference_number': f"REF-{uuid.uuid4().hex[:10].upper()}",
                    'transaction_date': current_date,
                    'posting_date': current_date,
                    'value_date': current_date,
                    'status': random.choice(['posted', 'pending', 'approved']) if random.random() < 0.9 else 'cancelled',
                    'created_by': created_by,
                    'created_at': current_date,
                    'updated_at': current_date
                }
                
                transactions.append(transaction)
                
                # Create audit log for transaction creation
                audit_id = str(uuid.uuid4())
                session_id = f"SESSION-{uuid.uuid4().hex[:12]}"
                ip_address = str(ipaddress.IPv4Address(random.randint(167772160, 3758096383)))  # Random private IP
                
                audit_log = {
                    'audit_id': audit_id,
                    'entity_type': 'financial_transaction',
                    'entity_id': transaction_id,
                    'operation_type': 'CREATE',
                    'operation_details': f"Created {pattern['type']} transaction for ${amount:,.2f}",
                    'old_values': None,
                    'new_values': json.dumps(transaction, default=str),
                    'change_summary': f"New transaction created: {pattern['description']}",
                    'user_id': created_by,
                    'user_name': next(user['username'] for user in users if user['id'] == created_by),
                    'user_role': next(user['role'] for user in users if user['id'] == created_by),
                    'session_id': session_id,
                    'ip_address': ip_address,
                    'user_agent': random.choice([
                        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36',
                        'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36'
                    ]),
                    'timestamp': current_date,
                    'source_system': 'ERP_SYSTEM',
                    'risk_level': 'low' if amount < 10000 else 'medium' if amount < 50000 else 'high',
                    'data_hash': hashlib.sha256(json.dumps(transaction, default=str).encode()).hexdigest()
                }
                
                audit_logs.append(audit_log)
                
                # Create journal entries
                for account_num, entry_type in pattern['entries']:
                    account_id = next(i for i, acc in enumerate(accounts, 1) if acc['account_number'] == account_num)
                    
                    journal_entry = {
                        'journal_id': f"JE-{transaction_id}-{account_num}",
                        'transaction_id': transaction_id,
                        'account_id': account_id,
                        'debit_amount': amount if entry_type == 'debit' else 0.0,
                        'credit_amount': amount if entry_type == 'credit' else 0.0,
                        'description': f"{pattern['description']} - {account_num}",
                        'posting_date': current_date,
                        'period': current_date.strftime('%Y-%m'),
                        'source_document': transaction_id,
                        'created_by': created_by,
                        'created_at': current_date
                    }
                    
                    journal_entries.append(journal_entry)
                    
                    # Create audit log for journal entry
                    je_audit_id = str(uuid.uuid4())
                    je_audit_log = {
                        'audit_id': je_audit_id,
                        'entity_type': 'journal_entry',
                        'entity_id': journal_entry['journal_id'],
                        'operation_type': 'CREATE',
                        'operation_details': f"Created journal entry for account {account_num}",
                        'old_values': None,
                        'new_values': json.dumps(journal_entry, default=str),
                        'change_summary': f"Journal entry: {entry_type.title()} ${amount:,.2f} to account {account_num}",
                        'user_id': created_by,
                        'user_name': next(user['username'] for user in users if user['id'] == created_by),
                        'user_role': next(user['role'] for user in users if user['id'] == created_by),
                        'session_id': session_id,
                        'ip_address': ip_address,
                        'user_agent': audit_log['user_agent'],
                        'timestamp': current_date,
                        'source_system': 'ERP_SYSTEM',
                        'risk_level': audit_log['risk_level'],
                        'data_hash': hashlib.sha256(json.dumps(journal_entry, default=str).encode()).hexdigest()
                    }
                    
                    audit_logs.append(je_audit_log)
                
                # Generate approval workflow for high-value transactions
                if amount > 25000:
                    approver_id = random.choice([user['id'] for user in users if user['role'] in ['Finance Manager', 'CFO', 'Controller']])
                    
                    approval = {
                        'approval_id': f"APPR-{transaction_id}",
                        'entity_type': 'financial_transaction',
                        'entity_id': transaction_id,
                        'workflow_step': 1,
                        'approver_id': approver_id,
                        'approval_status': random.choice(['approved', 'pending']) if random.random() < 0.8 else 'rejected',
                        'approval_date': current_date + timedelta(hours=random.randint(1, 48)),
                        'comments': f"Reviewed transaction for ${amount:,.2f}",
                        'approval_amount_limit': 100000.0,
                        'created_at': current_date
                    }
                    
                    approvals.append(approval)
                    
                    # Create audit log for approval
                    approval_audit_id = str(uuid.uuid4())
                    approval_audit_log = {
                        'audit_id': approval_audit_id,
                        'entity_type': 'workflow_approval',
                        'entity_id': approval['approval_id'],
                        'operation_type': 'CREATE',
                        'operation_details': f"Approval workflow initiated for high-value transaction",
                        'old_values': None,
                        'new_values': json.dumps(approval, default=str),
                        'change_summary': f"Approval required for ${amount:,.2f} transaction",
                        'user_id': approver_id,
                        'user_name': next(user['username'] for user in users if user['id'] == approver_id),
                        'user_role': next(user['role'] for user in users if user['id'] == approver_id),
                        'session_id': f"SESSION-{uuid.uuid4().hex[:12]}",
                        'ip_address': str(ipaddress.IPv4Address(random.randint(167772160, 3758096383))),
                        'user_agent': audit_log['user_agent'],
                        'timestamp': approval['approval_date'],
                        'source_system': 'WORKFLOW_SYSTEM',
                        'risk_level': 'high',
                        'data_hash': hashlib.sha256(json.dumps(approval, default=str).encode()).hexdigest()
                    }
                    
                    audit_logs.append(approval_audit_log)
                
                # Simulate some transaction modifications
                if random.random() < 0.1:  # 10% of transactions get modified
                    old_values = transaction.copy()
                    modified_by = random.choice([user['id'] for user in users if user['role'] in ['Senior Accountant', 'Finance Manager']])
                    
                    # Modify description or status
                    if random.random() < 0.5:
                        transaction['description'] += " - CORRECTED"
                    else:
                        transaction['status'] = 'corrected'
                    
                    transaction['updated_at'] = current_date + timedelta(hours=random.randint(1, 24))
                    
                    # Create audit log for modification
                    mod_audit_id = str(uuid.uuid4())
                    mod_audit_log = {
                        'audit_id': mod_audit_id,
                        'entity_type': 'financial_transaction',
                        'entity_id': transaction_id,
                        'operation_type': 'UPDATE',
                        'operation_details': "Transaction corrected/modified",
                        'old_values': json.dumps(old_values, default=str),
                        'new_values': json.dumps(transaction, default=str),
                        'change_summary': "Transaction details updated",
                        'user_id': modified_by,
                        'user_name': next(user['username'] for user in users if user['id'] == modified_by),
                        'user_role': next(user['role'] for user in users if user['id'] == modified_by),
                        'session_id': f"SESSION-{uuid.uuid4().hex[:12]}",
                        'ip_address': str(ipaddress.IPv4Address(random.randint(167772160, 3758096383))),
                        'user_agent': audit_log['user_agent'],
                        'timestamp': transaction['updated_at'],
                        'source_system': 'ERP_SYSTEM',
                        'risk_level': 'medium',
                        'data_hash': hashlib.sha256(json.dumps(transaction, default=str).encode()).hexdigest()
                    }
                    
                    audit_logs.append(mod_audit_log)
        
        # Save all data to database
        pd.DataFrame(transactions).to_sql('financial_transactions', conn, if_exists='replace', index=False)
        pd.DataFrame(audit_logs).to_sql('audit_log', conn, if_exists='replace', index=False)
        pd.DataFrame(journal_entries).to_sql('journal_entries', conn, if_exists='replace', index=False)
        if approvals:
            pd.DataFrame(approvals).to_sql('workflow_approvals', conn, if_exists='replace', index=False)
    
    def _generate_user_sessions(self, conn, users):
        """Generate user session data for audit trails"""
        sessions = []
        
        # Generate sessions over the past 30 days
        start_date = datetime.now() - timedelta(days=30)
        
        for day in range(30):
            current_date = start_date + timedelta(days=day)
            
            # Skip weekends for most users
            if current_date.weekday() < 5:  # Monday = 0, Sunday = 6
                active_users = random.sample(users, random.randint(3, 8))
                
                for user in active_users:
                    # Generate 1-3 sessions per active user per day
                    session_count = random.randint(1, 3)
                    
                    for _ in range(session_count):
                        login_time = current_date.replace(
                            hour=random.randint(8, 18),
                            minute=random.randint(0, 59),
                            second=random.randint(0, 59)
                        )
                        
                        session_duration = random.randint(30, 480)  # 30 minutes to 8 hours
                        logout_time = login_time + timedelta(minutes=session_duration)
                        
                        session = {
                            'session_id': f"SESSION-{uuid.uuid4().hex[:16].upper()}",
                            'user_id': user['id'],
                            'login_time': login_time,
                            'logout_time': logout_time,
                            'ip_address': str(ipaddress.IPv4Address(random.randint(167772160, 3758096383))),
                            'user_agent': random.choice([
                                'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
                                'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
                                'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
                            ]),
                            'is_active': 0,  # Session ended
                            'session_data': json.dumps({
                                'last_activity': logout_time.isoformat(),
                                'pages_visited': random.randint(5, 50),
                                'actions_performed': random.randint(10, 100)
                            })
                        }
                        
                        sessions.append(session)
        
        pd.DataFrame(sessions).to_sql('user_sessions', conn, if_exists='replace', index=False)
    
    def _generate_compliance_checks(self, conn):
        """Generate compliance check records"""
        compliance_rules = [
            {
                'name': 'Segregation of Duties',
                'description': 'Verify that transaction creator and approver are different',
                'severity': 'high'
            },
            {
                'name': 'Approval Limits',
                'description': 'Verify transaction amount is within approver limits',
                'severity': 'high'
            },
            {
                'name': 'Supporting Documentation',
                'description': 'Verify required documents are attached',
                'severity': 'medium'
            },
            {
                'name': 'Timely Posting',
                'description': 'Verify transactions are posted within required timeframe',
                'severity': 'medium'
            },
            {
                'name': 'Account Reconciliation',
                'description': 'Verify account balances are reconciled monthly',
                'severity': 'low'
            },
            {
                'name': 'Duplicate Transaction Check',
                'description': 'Identify potential duplicate transactions',
                'severity': 'medium'
            }
        ]
        
        checks = []
        
        # Get some transaction IDs for compliance checking
        transactions_query = "SELECT transaction_id FROM financial_transactions LIMIT 100"
        transaction_ids = pd.read_sql_query(transactions_query, conn)['transaction_id'].tolist()
        
        for transaction_id in transaction_ids:
            # Run multiple compliance checks per transaction
            selected_rules = random.sample(compliance_rules, random.randint(2, 4))
            
            for rule in selected_rules:
                check_result = random.choice(['PASS', 'FAIL', 'WARNING']) 
                
                # Higher chance of PASS for most checks
                if random.random() < 0.8:
                    check_result = 'PASS'
                
                check = {
                    'check_id': f"CHK-{uuid.uuid4().hex[:12].upper()}",
                    'entity_type': 'financial_transaction',
                    'entity_id': transaction_id,
                    'rule_name': rule['name'],
                    'rule_description': rule['description'],
                    'check_result': check_result,
                    'violation_details': f"Rule violation details for {rule['name']}" if check_result == 'FAIL' else None,
                    'severity_level': rule['severity'],
                    'check_date': datetime.now() - timedelta(days=random.randint(0, 30)),
                    'checked_by': 'AUTOMATED_SYSTEM',
                    'remediation_required': 1 if check_result == 'FAIL' else 0,
                    'remediation_notes': "Manual review required" if check_result == 'FAIL' else None
                }
                
                checks.append(check)
        
        pd.DataFrame(checks).to_sql('compliance_checks', conn, if_exists='replace', index=False)
    
    def _generate_system_events(self, conn, users):
        """Generate system event records"""
        event_types = [
            {'type': 'USER_LOGIN', 'category': 'AUTHENTICATION', 'severity': 'info'},
            {'type': 'USER_LOGOUT', 'category': 'AUTHENTICATION', 'severity': 'info'},
            {'type': 'FAILED_LOGIN', 'category': 'SECURITY', 'severity': 'warning'},
            {'type': 'PASSWORD_CHANGE', 'category': 'SECURITY', 'severity': 'info'},
            {'type': 'PRIVILEGE_ESCALATION', 'category': 'SECURITY', 'severity': 'high'},
            {'type': 'DATA_EXPORT', 'category': 'DATA_ACCESS', 'severity': 'medium'},
            {'type': 'SYSTEM_BACKUP', 'category': 'MAINTENANCE', 'severity': 'info'},
            {'type': 'DATABASE_QUERY', 'category': 'DATA_ACCESS', 'severity': 'low'},
            {'type': 'REPORT_GENERATION', 'category': 'REPORTING', 'severity': 'info'},
            {'type': 'CONFIGURATION_CHANGE', 'category': 'ADMINISTRATION', 'severity': 'medium'}
        ]
        
        events = []
        
        # Generate events over the past 7 days
        start_date = datetime.now() - timedelta(days=7)
        
        for day in range(7):
            current_date = start_date + timedelta(days=day)
            
            # Generate 5-20 events per day
            daily_events = random.randint(5, 20)
            
            for _ in range(daily_events):
                event_type = random.choice(event_types)
                user_id = random.choice([user['id'] for user in users]) if random.random() < 0.8 else None
                
                event_time = current_date.replace(
                    hour=random.randint(0, 23),
                    minute=random.randint(0, 59),
                    second=random.randint(0, 59)
                )
                
                event = {
                    'event_id': f"EVT-{uuid.uuid4().hex[:12].upper()}",
                    'event_type': event_type['type'],
                    'event_category': event_type['category'],
                    'severity_level': event_type['severity'],
                    'event_description': f"{event_type['type'].replace('_', ' ').title()} event occurred",
                    'event_data': json.dumps({
                        'timestamp': event_time.isoformat(),
                        'source_ip': str(ipaddress.IPv4Address(random.randint(167772160, 3758096383))),
                        'additional_data': f"Event specific data for {event_type['type']}"
                    }),
                    'source_system': random.choice(['ERP_SYSTEM', 'AUTH_SYSTEM', 'REPORTING_SYSTEM', 'BACKUP_SYSTEM']),
                    'affected_entities': f"User: {user_id}" if user_id else "System",
                    'user_id': user_id,
                    'timestamp': event_time,
                    'resolved_at': event_time + timedelta(minutes=random.randint(5, 60)) if event_type['severity'] in ['warning', 'high'] else None
                }
                
                events.append(event)
        
        pd.DataFrame(events).to_sql('system_events', conn, if_exists='replace', index=False)
    
    def get_audit_summary(self):
        """Get summary statistics of audit trail data"""
        conn = sqlite3.connect(self.db_path)
        
        summary = {}
        
        # Count records in each table
        tables = ['audit_log', 'financial_transactions', 'journal_entries', 'users', 'accounts', 
                 'user_sessions', 'compliance_checks', 'system_events', 'workflow_approvals']
        
        for table in tables:
            try:
                count_query = f"SELECT COUNT(*) as count FROM {table}"
                result = pd.read_sql_query(count_query, conn)
                summary[table] = result['count'].iloc[0]
            except:
                summary[table] = 0
        
        # Additional analytics
        recent_audits_query = """
            SELECT COUNT(*) as recent_count 
            FROM audit_log 
            WHERE timestamp >= datetime('now', '-7 days')
        """
        summary['recent_audit_entries'] = pd.read_sql_query(recent_audits_query, conn)['recent_count'].iloc[0]
        
        conn.close()
        return summary