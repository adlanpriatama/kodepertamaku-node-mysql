import express from 'express';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import pool from './db.js';

const app = express();
app.use(express.json());
app.use(express.static('public'));

const SECRET = process.env.JWT_SECRET;

// --- MIDDLEWARE CEK TOKEN ---
function cekToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1]; // Format: "Bearer <token>"

    if (!token) return res.status(401).json({ message: 'Akses ditolak, silakan login' });

    jwt.verify(token, SECRET, (err, user) => {
        if (err) return res.status(403).json({ message: 'Token tidak valid' });
        req.user = user; // Menyimpan { id, username } ke request
        next();
    });
}

// --- RUTE AUTENTIKASI ---
// REGISTER
app.post('/register', async (req, res) => {
    try {
        const { username, password } = req.body;
        const hashedPassword = await bcrypt.hash(password, 10);

        await pool.query(
            'INSERT INTO users (username, password) VALUES (?, ?)',
            [username, hashedPassword]
        );
        res.status(201).json({ message: 'Registrasi berhasil! Silakan login.' });
    } catch (err) {
        if (err.code === 'ER_DUP_ENTRY') {
            return res.status(400).json({ message: 'Username sudah dipakai' });
        }
        res.status(500).json({ error: err.message });
    }
});

// LOGIN
app.post('/login', async (req, res) => {
    try {
        const { username, password } = req.body;
        const [users] = await pool.query('SELECT * FROM users WHERE username = ?', [username]);

        if (users.length === 0) {
            return res.status(401).json({ message: 'Username tidak ditemukan' });
        }

        const user = users[0];
        const cocok = await bcrypt.compare(password, user.password);
        if (!cocok) {
            return res.status(401).json({ message: 'Password salah' });
        }

        const token = jwt.sign({ id: user.id, username: user.username }, SECRET, { expiresIn: '1d' });
        res.json({ token, username: user.username });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// --- RUTE TUGAS (TERPROTEKSI) ---
app.get('/tugas', cekToken, async (req, res) => {
    try {
        const [rows] = await pool.query('SELECT * FROM tugas WHERE user_id = ?', [req.user.id]);
        res.json(rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/tugas', cekToken, async (req, res) => {
    try {
        const { judul } = req.body;
        const [result] = await pool.query(
            'INSERT INTO tugas (judul, user_id) VALUES (?, ?)',
            [judul, req.user.id]
        );
        res.status(201).json({ id: result.insertId, judul });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.put('/tugas/:id', cekToken, async (req, res) => {
    try {
        const { id } = req.params;
        const { judul, status } = req.body;
        const [result] = await pool.query(
            'UPDATE tugas SET judul = ?, status = ? WHERE id = ? AND user_id = ?',
            [judul, status, id, req.user.id]
        );
        if (result.affectedRows === 0) return res.status(404).json({ message: 'Tugas tidak ditemukan' });
        res.json({ message: 'Tugas diperbarui' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.delete('/tugas/:id', cekToken, async (req, res) => {
    try {
        const { id } = req.params;
        const [result] = await pool.query(
            'DELETE FROM tugas WHERE id = ? AND user_id = ?',
            [id, req.user.id]
        );
        if (result.affectedRows === 0) return res.status(404).json({ message: 'Tugas tidak ditemukan' });
        res.json({ message: 'Tugas dihapus' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.listen(3000, () => console.log('Server berjalan di http://localhost:3000'));
