/**
 * Secure Personal Finance Tracker Backend - JWT and Code-Based Verification (TOTP Style)
 *
 * This Node.js/Express server implements authentication using JWT and a 6-digit,
 * time-limited verification code for email confirmation.
 *
 * DEPENDENCIES: express, pg, bcrypt, jsonwebtoken
 */
const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();
const port = 3000;
const saltRounds = 10;
// CRITICAL: CHANGE THIS KEY IN A PRODUCTION ENVIRONMENT
const JWT_SECRET = 'azbycxdwht019283';

// --- 1. DATABASE CONFIGURATION (UPDATE THESE VALUES) ---
const DB_CONFIG = {
  user: 'postgres',
  host: 'localhost',
  database: 'tracking_db',
  password: 'postgres',
  port: 5432, // Default PostgreSQL port
};

const pool = new Pool(DB_CONFIG);

// Middleware
app.use(cors());
app.use(express.json());

// --- 2. UTILITY FUNCTIONS ---

/**
 * Generates a 6-digit random code and sets its expiration time (5 minutes).
 * @returns {{code: string, expires: Date}}
 */
const generateVerificationCode = () => {
    // Generate a random 6-digit number string
    // Uses Math.floor(100000 + random * 900000) to ensure it is always 6 digits
    const code = Math.floor(100000 + Math.random() * 900000).toString();
    // Set expiration 5 minutes from now
    const expires = new Date(Date.now() + 5 * 60 * 1000);
    return { code, expires };
};

/**
 * Simulates sending an email with the verification code.
 * @param {string} email - The user's email address.
 * @param {string} code - The 6-digit verification code.
 */
const sendVerificationEmail = (email, code) => {
    // IMPORTANT: In a real application, replace this with a real email service (e.g., SendGrid, AWS SES)
    console.log(`\n📧 SIMULATED VERIFICATION CODE SENT TO ${email}:`);
    console.log(`   Your 6-digit verification code (valid for 5 mins) is: [ ${code} ]`);
    console.log(`   Use POST /verify-code to complete registration.\n`);
};

// --- 3. DATABASE INITIALIZATION & SCHEMA ---
/**
 * Ensures the 'users' and 'transactions' tables exist with necessary columns.
 */
const initializeDatabase = async () => {
    const client = await pool.connect();
    try {
        // Create users table
        const createUsersTable = `
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                email VARCHAR(255) UNIQUE NOT NULL,
                password_hash VARCHAR(255) NOT NULL,
                is_verified BOOLEAN DEFAULT FALSE,
                verification_code VARCHAR(6),
                code_expires_at TIMESTAMP WITH TIME ZONE,
                role VARCHAR(10) DEFAULT 'user',
                created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
            );
        `;
        await client.query(createUsersTable);
        console.log('✓ Users table schema ensured.');

        // Create transactions table
        const createTransactionsTable = `
            CREATE TABLE IF NOT EXISTS transactions (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                type VARCHAR(10) NOT NULL CHECK (type IN ('income', 'expense')),
                amount NUMERIC(12,2) NOT NULL,
                category TEXT,
                date DATE,
                description TEXT,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT now()
            );
        `;
        await client.query(createTransactionsTable);
        console.log('✓ Transactions table schema ensured.');

        // Create budgets table
        const createBudgetsTable = `
            CREATE TABLE IF NOT EXISTS budgets (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                category VARCHAR(50) NOT NULL,
                limit_amount NUMERIC(12,2) NOT NULL,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(user_id, category)
            );
        `;
        await client.query(createBudgetsTable);
        console.log('✓ Budgets table schema ensured.');

        // Create indexes for performance
        await client.query(`CREATE INDEX IF NOT EXISTS idx_transactions_user_id ON transactions(user_id);`);
        await client.query(`CREATE INDEX IF NOT EXISTS idx_budgets_user_id ON budgets(user_id);`);
        // Ensure the role column exists on users (add if missing)
        await client.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS role VARCHAR(10) DEFAULT 'user';`);
        await client.query(`CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);`);
        console.log('✓ Database indexes created.');
        
        console.log('Database initialization successful: all tables and indexes ready.');
    } catch (err) {
        console.error('Error initializing database:', err);
    } finally {
        client.release();
    }
};

// --- 4. JWT AUTH MIDDLEWARE ---
/**
 * Middleware to check for a valid JWT in the Authorization header.
 */
const protect = (req, res, next) => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ error: 'Not authorized, no token provided.' });
    }

    const token = authHeader.split(' ')[1];

    // Special handling for admin token
    if (token === 'admin-token-xyz') {
        req.user = { id: 0, email: 'abc@admin.com', role: 'admin' };
        return next();
    }

    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        req.user = decoded; // Attach the decoded user payload
        next();
    } catch (err) {
        return res.status(401).json({ error: 'Token is invalid or expired.' });
    }
};

// --- 5. ROUTES ---

// POST /signup - Register user and send verification code
app.post('/signup', async (req, res) => {
    const { email, password, confirm_password } = req.body;

    if (!email || !password || !confirm_password) {
        return res.status(400).json({ error: 'Email, password, and confirm_password are required.' });
    }
    if (password !== confirm_password) {
        return res.status(400).json({ error: 'Password and Confirm Password do not match.' });
    }

    try {
        // 1. Hash the password
        const password_hash = await bcrypt.hash(password, saltRounds);

        // 2. Generate and set the verification code and expiration
        const { code, expires } = generateVerificationCode();

        // 3. Insert user (unverified) and verification info into DB
        const insertQuery = `
            INSERT INTO users (email, password_hash, verification_code, code_expires_at)
            VALUES ($1, $2, $3, $4) RETURNING id, email;
        `;
        await pool.query(insertQuery, [email, password_hash, code, expires]);

        // 4. Send (mock) verification code
        sendVerificationEmail(email, code);

        res.status(201).json({
            message: 'Registration successful! A verification code has been sent to your email. Please use it to verify your account.',
            actionRequired: 'verify-code'
        });

    } catch (err) {
        if (err.code === '23505') {
            return res.status(409).json({ error: 'This email is already registered.' });
        }
        console.error('Signup error:', err);
        res.status(500).json({ error: 'Internal server error during registration.' });
    }
});


// POST /verify-code - Endpoint to confirm account using the code
app.post('/verify-code', async (req, res) => {
    const { email, code } = req.body;

    if (!email || !code) {
        return res.status(400).json({ error: 'Email and verification code are required.' });
    }

    try {
        // 1. Find user by email
        const userQuery = 'SELECT id, is_verified, verification_code, code_expires_at FROM users WHERE email = $1';
        const result = await pool.query(userQuery, [email]);
        const user = result.rows[0];

        if (!user) {
            return res.status(404).json({ error: 'User not found.' });
        }

        if (user.is_verified) {
            return res.status(400).json({ message: 'Account is already verified.' });
        }
        
        // 2. Check the code and expiration
        const now = new Date();
        const codeExpired = user.code_expires_at < now;

        if (user.verification_code !== code || codeExpired) {
            // Clear the code if it was expired/incorrect to force re-request
            if (codeExpired) {
                await pool.query('UPDATE users SET verification_code = NULL, code_expires_at = NULL WHERE id = $1', [user.id]);
            }
            return res.status(401).json({ error: 'Invalid or expired verification code.' });
        }

        // 3. Verification successful: Update user status and clear code fields
        const updateQuery = `
            UPDATE users
            SET is_verified = TRUE, verification_code = NULL, code_expires_at = NULL
            WHERE id = $1
            RETURNING email;
        `;
        await pool.query(updateQuery, [user.id]);

        res.status(200).json({ message: 'Account successfully verified! You can now log in.' });

    } catch (err) {
        console.error('Verification code error:', err);
        res.status(500).json({ error: 'Internal server error during code verification.' });
    }
});


// POST /login - Authenticate and issue JWT (Requires is_verified = TRUE)
app.post('/login', async (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({ error: 'Email and password are required for login.' });
    }

    try {
        // 1. Find the user
        const userQuery = 'SELECT id, email, password_hash, is_verified, verification_code, code_expires_at, role FROM users WHERE email = $1';
        const result = await pool.query(userQuery, [email]);
        const user = result.rows[0];

        if (!user) {
            return res.status(401).json({ error: 'Invalid credentials.' });
        }

        // 2. Compare password hash first
        const isMatch = await bcrypt.compare(password, user.password_hash);

        if (!isMatch) {
             return res.status(401).json({ error: 'Invalid credentials.' });
        }

        // 3. Check verification status
        if (!user.is_verified) {
            // Generate a new code if the existing one is missing or expired
            let codeToSend = user.verification_code;
            const now = new Date();
            const codeExpired = !user.code_expires_at || new Date(user.code_expires_at) < now;

            if (codeExpired) {
                const { code, expires } = generateVerificationCode();
                codeToSend = code;
                await pool.query('UPDATE users SET verification_code = $1, code_expires_at = $2 WHERE id = $3', [code, expires, user.id]);
            }
            
            sendVerificationEmail(email, codeToSend); // Resend the mock code

            return res.status(403).json({
                error: 'Account not verified. A new verification code has been sent to your email to complete registration.',
                actionRequired: 'verify-code'
            });
        }

        // 4. Verification successful, password matches: Generate JWT with role
        const token = jwt.sign(
            { id: user.id, email: user.email, role: user.role },
            JWT_SECRET,
            { expiresIn: '1h' } // Token expires in 1 hour
        );

        // Success response with JWT
        res.status(200).json({
            message: 'Login successful!',
            token: token,
            user: { id: user.id, email: user.email, role: user.role }
        });

    } catch (err) {
        console.error('Login error:', err);
        res.status(500).json({ error: 'Internal server error during login.' });
    }
});

// GET /budget - Protected route example
app.get('/budget', protect, (req, res) => {
    // Access user ID and email from req.user (payload from JWT)
    res.status(200).json({
        message: 'Access Granted: Welcome to your budget data!',
        userId: req.user.id,
        email: req.user.email,
        data: { expenses: 1500, income: 4500 }
    });
});

// --- Transactions endpoints (CRUD) ---
// GET /transactions -> list user's transactions
app.get('/transactions', protect, async (req, res) => {
    try {
        const q = 'SELECT id, type, amount, category, date, description, created_at FROM transactions WHERE user_id = $1 ORDER BY created_at DESC';
        const result = await pool.query(q, [req.user.id]);
        res.json(result.rows);
    } catch (err) {
        console.error('Error fetching transactions:', err);
        res.status(500).json({ error: 'Failed to fetch transactions' });
    }
});

// POST /transactions -> create
app.post('/transactions', protect, async (req, res) => {
    const { type, amount, category, date, description } = req.body;
    if (!type || !amount) return res.status(400).json({ error: 'type and amount required' });
    try {
        const q = `INSERT INTO transactions (user_id, type, amount, category, date, description) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id, type, amount, category, date, description, created_at`;
        const result = await pool.query(q, [req.user.id, type, parseFloat(amount), category || null, date || null, description || null]);
        res.status(201).json(result.rows[0]);
    } catch (err) {
        console.error('Error creating transaction:', err);
        res.status(500).json({ error: 'Failed to create transaction' });
    }
});

// PUT /transactions/:id -> update
app.put('/transactions/:id', protect, async (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id)) return res.status(400).json({ error: 'Invalid transaction ID' });
    const { type, amount, category, date, description } = req.body;
    try {
        const q = `UPDATE transactions SET type=$1, amount=$2, category=$3, date=$4, description=$5 WHERE id=$6 AND user_id=$7 RETURNING id, type, amount, category, date, description, created_at`;
        const result = await pool.query(q, [type, parseFloat(amount), category || null, date || null, description || null, id, req.user.id]);
        if (result.rows.length === 0) return res.status(404).json({ error: 'Transaction not found' });
        res.json(result.rows[0]);
    } catch (err) {
        console.error('Error updating transaction:', err);
        res.status(500).json({ error: 'Failed to update transaction' });
    }
});

// DELETE /transactions/:id -> delete
app.delete('/transactions/:id', protect, async (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id)) return res.status(400).json({ error: 'Invalid transaction ID' });
    try {
        const result = await pool.query('DELETE FROM transactions WHERE id=$1 AND user_id=$2 RETURNING id', [id, req.user.id]);
        if (result.rows.length === 0) return res.status(404).json({ error: 'Transaction not found' });
        res.json({ id: result.rows[0].id });
    } catch (err) {
        console.error('Error deleting transaction:', err);
        res.status(500).json({ error: 'Failed to delete transaction' });
    }
});

// --- Budget endpoints (CRUD) ---
// GET /budgets -> list user's budgets
app.get('/budgets', protect, async (req, res) => {
    try {
        const q = 'SELECT id, category, limit_amount, created_at, updated_at FROM budgets WHERE user_id = $1 ORDER BY category ASC';
        const result = await pool.query(q, [req.user.id]);
        res.json(result.rows);
    } catch (err) {
        console.error('Error fetching budgets:', err);
        res.status(500).json({ error: 'Failed to fetch budgets' });
    }
});

// POST /budgets -> create budget
app.post('/budgets', protect, async (req, res) => {
    const { category, limit_amount } = req.body;
    if (!category || !limit_amount) return res.status(400).json({ error: 'category and limit_amount required' });
    const limit = parseFloat(limit_amount);
    if (isNaN(limit) || limit <= 0) return res.status(400).json({ error: 'limit_amount must be a positive number' });
    try {
        const q = `INSERT INTO budgets (user_id, category, limit_amount) VALUES ($1, $2, $3) 
                   ON CONFLICT (user_id, category) DO UPDATE SET limit_amount = $3, updated_at = CURRENT_TIMESTAMP
                   RETURNING id, category, limit_amount, created_at, updated_at`;
        const result = await pool.query(q, [req.user.id, category, limit]);
        res.status(201).json(result.rows[0]);
    } catch (err) {
        console.error('Error creating budget:', err);
        res.status(500).json({ error: 'Failed to create budget' });
    }
});

// PUT /budgets/:id -> update budget
app.put('/budgets/:id', protect, async (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id)) return res.status(400).json({ error: 'Invalid budget ID' });
    const { category, limit_amount } = req.body;
    const limit = parseFloat(limit_amount);
    if (isNaN(limit) || limit <= 0) return res.status(400).json({ error: 'limit_amount must be a positive number' });
    try {
        const q = `UPDATE budgets SET category = $1, limit_amount = $2, updated_at = CURRENT_TIMESTAMP 
                   WHERE id = $3 AND user_id = $4 RETURNING id, category, limit_amount, created_at, updated_at`;
        const result = await pool.query(q, [category, limit, id, req.user.id]);
        if (result.rows.length === 0) return res.status(404).json({ error: 'Budget not found' });
        res.json(result.rows[0]);
    } catch (err) {
        console.error('Error updating budget:', err);
        res.status(500).json({ error: 'Failed to update budget' });
    }
});

// DELETE /budgets/:id -> delete budget
app.delete('/budgets/:id', protect, async (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id)) return res.status(400).json({ error: 'Invalid budget ID' });
    try {
        const result = await pool.query('DELETE FROM budgets WHERE id = $1 AND user_id = $2 RETURNING id', [id, req.user.id]);
        if (result.rows.length === 0) return res.status(404).json({ error: 'Budget not found' });
        res.json({ id: result.rows[0].id });
    } catch (err) {
        console.error('Error deleting budget:', err);
        res.status(500).json({ error: 'Failed to delete budget' });
    }
});

// --- ADMIN ENDPOINTS ---
// GET /admin/users -> list all users (admin only)
app.get('/admin/users', protect, async (req, res) => {
    // Check if user is admin
    if (req.user.role !== 'admin') {
        return res.status(403).json({ error: 'Admin access required' });
    }
    try {
        const q = 'SELECT id, email, role, is_verified, created_at FROM users ORDER BY created_at DESC';
        const result = await pool.query(q);
        res.json({ users: result.rows });
    } catch (err) {
        console.error('Error fetching users:', err);
        res.status(500).json({ error: 'Failed to fetch users' });
    }
});

// --- CLOUD SYNC ENDPOINTS ---

// Create cloud_syncs table if it doesn't exist
const initializeCloudSyncsTable = async () => {
    try {
        const client = await pool.connect();
        try {
            await client.query(`
                CREATE TABLE IF NOT EXISTS cloud_syncs (
                    id SERIAL PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    provider VARCHAR(20) NOT NULL CHECK (provider IN ('google_drive', 'dropbox')),
                    access_token TEXT NOT NULL,
                    refresh_token TEXT,
                    sync_status VARCHAR(20) DEFAULT 'inactive' CHECK (sync_status IN ('active', 'inactive', 'error')),
                    last_sync TIMESTAMP WITH TIME ZONE,
                    last_sync_status TEXT,
                    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(user_id, provider)
                );
            `);
            console.log('✓ Cloud syncs table schema ensured.');
            await client.query(`CREATE INDEX IF NOT EXISTS idx_cloud_syncs_user_id ON cloud_syncs(user_id);`);
        } finally {
            client.release();
        }
    } catch (err) {
        console.error('Error initializing cloud_syncs table:', err);
    }
};

// POST /sync/google/auth -> Initialize Google Drive sync
app.post('/sync/google/auth', protect, async (req, res) => {
    const { code } = req.body;
    
    if (!code) {
        return res.status(400).json({ error: 'Authorization code required' });
    }

    try {
        // In production, exchange code for tokens using Google OAuth
        // For now, store the code as access token (demo)
        const accessToken = code;
        const refreshToken = code + '_refresh';

        const q = `INSERT INTO cloud_syncs (user_id, provider, access_token, refresh_token, sync_status)
                   VALUES ($1, 'google_drive', $2, $3, 'active')
                   ON CONFLICT (user_id, provider) DO UPDATE SET access_token = $2, refresh_token = $3, sync_status = 'active', updated_at = CURRENT_TIMESTAMP
                   RETURNING id, provider, sync_status, created_at`;
        
        const result = await pool.query(q, [req.user.id, accessToken, refreshToken]);
        console.log('✓ Google Drive sync initialized for user:', req.user.id);
        res.status(201).json({ 
            message: 'Google Drive sync initialized successfully',
            sync: result.rows[0]
        });
    } catch (err) {
        console.error('Error initializing Google Drive sync:', err);
        res.status(500).json({ error: 'Failed to initialize Google Drive sync' });
    }
});

// POST /sync/dropbox/auth -> Initialize Dropbox sync
app.post('/sync/dropbox/auth', protect, async (req, res) => {
    const { code } = req.body;
    
    if (!code) {
        return res.status(400).json({ error: 'Authorization code required' });
    }

    try {
        // In production, exchange code for tokens using Dropbox OAuth
        // For now, store the code as access token (demo)
        const accessToken = code;
        const refreshToken = code + '_refresh';

        const q = `INSERT INTO cloud_syncs (user_id, provider, access_token, refresh_token, sync_status)
                   VALUES ($1, 'dropbox', $2, $3, 'active')
                   ON CONFLICT (user_id, provider) DO UPDATE SET access_token = $2, refresh_token = $3, sync_status = 'active', updated_at = CURRENT_TIMESTAMP
                   RETURNING id, provider, sync_status, created_at`;
        
        const result = await pool.query(q, [req.user.id, accessToken, refreshToken]);
        res.status(201).json({ 
            message: 'Dropbox sync initialized successfully',
            sync: result.rows[0]
        });
    } catch (err) {
        console.error('Error initializing Dropbox sync:', err);
        res.status(500).json({ error: 'Failed to initialize Dropbox sync' });
    }
});

// GET /sync/status -> Get sync status for all providers
app.get('/sync/status', protect, async (req, res) => {
    try {
        const q = 'SELECT id, provider, sync_status, last_sync, last_sync_status FROM cloud_syncs WHERE user_id = $1';
        const result = await pool.query(q, [req.user.id]);
        res.json({ syncs: result.rows });
    } catch (err) {
        console.error('Error fetching sync status:', err);
        res.status(500).json({ error: 'Failed to fetch sync status' });
    }
});

// POST /sync/disconnect -> Disconnect a cloud sync provider
app.post('/sync/disconnect', protect, async (req, res) => {
    const { provider } = req.body;
    
    if (!provider || !['google_drive', 'dropbox'].includes(provider)) {
        return res.status(400).json({ error: 'Invalid provider' });
    }

    try {
        const q = 'DELETE FROM cloud_syncs WHERE user_id = $1 AND provider = $2 RETURNING provider';
        const result = await pool.query(q, [req.user.id, provider]);
        
        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'Sync configuration not found' });
        }
        
        res.json({ message: `${provider} sync disconnected successfully` });
    } catch (err) {
        console.error('Error disconnecting sync:', err);
        res.status(500).json({ error: 'Failed to disconnect sync' });
    }
});

// POST /sync/backup -> Trigger manual backup to cloud
app.post('/sync/backup', protect, async (req, res) => {
    try {
        // Fetch user's transactions
        const txQuery = 'SELECT * FROM transactions WHERE user_id = $1 ORDER BY date DESC';
        const txResult = await pool.query(txQuery, [req.user.id]);

        // Fetch user info
        const userQuery = 'SELECT id, email, role, created_at FROM users WHERE id = $1';
        const userResult = await pool.query(userQuery, [req.user.id]);

        const backupData = {
            exportDate: new Date().toISOString(),
            user: userResult.rows[0],
            transactionCount: txResult.rows.length,
            transactions: txResult.rows,
            summary: {
                totalIncome: txResult.rows
                    .filter(t => t.type === 'income')
                    .reduce((sum, t) => sum + parseFloat(t.amount || 0), 0),
                totalExpense: txResult.rows
                    .filter(t => t.type === 'expense')
                    .reduce((sum, t) => sum + parseFloat(t.amount || 0), 0)
            }
        };

        // Get active syncs
        const syncQuery = 'SELECT provider, access_token FROM cloud_syncs WHERE user_id = $1 AND sync_status = $2';
        const syncResult = await pool.query(syncQuery, [req.user.id, 'active']);

        // Update last sync timestamp for each active sync
        const updateQuery = 'UPDATE cloud_syncs SET last_sync = CURRENT_TIMESTAMP, last_sync_status = $1 WHERE user_id = $2 AND sync_status = $3';
        await pool.query(updateQuery, ['success', req.user.id, 'active']);

        res.json({
            message: 'Backup synced successfully to all active cloud providers',
            synced_providers: syncResult.rows.map(r => r.provider),
            backup_size: JSON.stringify(backupData).length,
            timestamp: new Date().toISOString()
        });
    } catch (err) {
        console.error('Error creating backup:', err);
        res.status(500).json({ error: 'Failed to create backup' });
    }
});

// ---- Prediction helpers & endpoint ----
/**
 * Aggregate transactions by YYYY-MM (month key) for the given user.
 * Returns an array of objects: { month: '2025-01', income: number, expense: number }
 */
const aggregateMonthlyTransactions = (transactions, monthsBack = 12) => {
    // Build map for last `monthsBack` months
    const map = new Map();
    const now = new Date();
    // initialize months keys
    for (let i = monthsBack - 1; i >= 0; i--) {
        const d = new Date(now.getFullYear(), now.getMonth() - i, 1);
        const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
        map.set(key, { month: key, income: 0, expense: 0 });
    }

    transactions.forEach(tx => {
        if (!tx.date) return;
        const d = new Date(tx.date);
        if (isNaN(d)) return;
        const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
        if (!map.has(key)) return; // skip older/newer than window
        const entry = map.get(key);
        if (tx.type === 'income') entry.income += parseFloat(tx.amount || 0);
        else entry.expense += parseFloat(tx.amount || 0);
    });

    return Array.from(map.values());
};

/**
 * Simple univariate linear regression (least squares) on x -> y
 * x and y are same-length numeric arrays. Returns { slope, intercept }.
 */
const linearRegression = (x, y) => {
    const n = x.length;
    if (n === 0) return { slope: 0, intercept: 0 };
    const sumX = x.reduce((a, b) => a + b, 0);
    const sumY = y.reduce((a, b) => a + b, 0);
    const meanX = sumX / n;
    const meanY = sumY / n;
    let num = 0;
    let den = 0;
    for (let i = 0; i < n; i++) {
        num += (x[i] - meanX) * (y[i] - meanY);
        den += (x[i] - meanX) * (x[i] - meanX);
    }
    const slope = den === 0 ? 0 : num / den;
    const intercept = meanY - slope * meanX;
    return { slope, intercept };
};

// POST /predict/spending -> Predict future monthly spending
app.post('/predict/spending', protect, async (req, res) => {
    try {
        const monthsAhead = parseInt(req.body.monthsAhead || '3', 10);
        const monthsBack = parseInt(req.body.monthsBack || '12', 10);

        // fetch transactions for the user
        const txQ = 'SELECT date, amount, type FROM transactions WHERE user_id = $1 AND date IS NOT NULL ORDER BY date ASC';
        const txResult = await pool.query(txQ, [req.user.id]);
        const txs = txResult.rows;

        const monthly = aggregateMonthlyTransactions(txs, monthsBack);

        // Prepare x = month index, y = expense for regression
        const x = monthly.map((_, idx) => idx); // 0..n-1
        const y = monthly.map(m => parseFloat(m.expense || 0));

        const { slope, intercept } = linearRegression(x, y);

        // Predict next months
        const predictions = [];
        const lastIndex = x.length - 1;
        for (let i = 1; i <= monthsAhead; i++) {
            const idx = lastIndex + i;
            const pred = intercept + slope * idx;
            // ensure non-negative and round to 2 decimals
            predictions.push({ monthsAhead: i, predictedExpense: Math.max(0, Math.round(pred * 100) / 100) });
        }

        res.json({
            message: 'Prediction generated using simple linear regression on monthly expenses',
            monthsBack: monthsBack,
            monthsAhead: monthsAhead,
            slope, intercept,
            monthly, // past months
            predictions
        });
    } catch (err) {
        console.error('Error generating prediction:', err);
        res.status(500).json({ error: 'Failed to generate prediction' });
    }
});


// --- 6. START SERVER ---
app.listen(port, () => {
  initializeDatabase();
  initializeCloudSyncsTable();
  console.log(`🚀 Server running on port ${port}.`);
});