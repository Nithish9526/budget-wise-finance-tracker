-- Add role column to users table if it doesn't exist
-- Note: This column is already created in initializeDatabase() during server startup
-- This migration is kept for reference and idempotent-safe execution
ALTER TABLE users ADD COLUMN IF NOT EXISTS role VARCHAR(10) DEFAULT 'user';

-- Create indexes for faster lookups (idempotent)
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);
