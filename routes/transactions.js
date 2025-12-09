const express = require('express');
const db = require('../db');
const { authenticateToken } = require('../middleware/auth');

const router = express.Router();

// All routes require authentication
router.use(authenticateToken);

// GET /api/transactions - list user's transactions
router.get('/', async (req, res) => {
  try {
    const result = await db.query('SELECT id, type, amount, category, date, description, created_at FROM transactions WHERE user_id = $1 ORDER BY created_at DESC', [req.user.id]);
    res.json({ transactions: result.rows });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// POST /api/transactions - create
router.post('/', async (req, res) => {
  const { type, amount, category, date, description } = req.body;
  if (!type || !amount) return res.status(400).json({ error: 'type and amount required' });
  try {
    const result = await db.query(
      'INSERT INTO transactions (user_id, type, amount, category, date, description) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id, type, amount, category, date, description, created_at',
      [req.user.id, type, amount, category || null, date || null, description || null]
    );
    res.status(201).json({ transaction: result.rows[0] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// PUT /api/transactions/:id - update
router.put('/:id', async (req, res) => {
  const id = req.params.id;
  const { type, amount, category, date, description } = req.body;
  try {
    const result = await db.query(
      `UPDATE transactions SET type=$1, amount=$2, category=$3, date=$4, description=$5 WHERE id=$6 AND user_id=$7 RETURNING id, type, amount, category, date, description, created_at`,
      [type, amount, category || null, date || null, description || null, id, req.user.id]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: 'Not found' });
    res.json({ transaction: result.rows[0] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// DELETE /api/transactions/:id - delete
router.delete('/:id', async (req, res) => {
  const id = req.params.id;
  try {
    const result = await db.query('DELETE FROM transactions WHERE id=$1 AND user_id=$2 RETURNING id', [id, req.user.id]);
    if (result.rows.length === 0) return res.status(404).json({ error: 'Not found' });
    res.json({ deletedId: result.rows[0].id });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

module.exports = router;
