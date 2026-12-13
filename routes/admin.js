
const express = require('express');
const db = require('../database/db');
const logSecurityEvent = require('../middleware/securityLogger');

const router = express.Router();

// ADMIN ACCESS PROTECTION
function adminOnly(req, res, next) {
    if (!req.session || !req.session.userId) {
        return res.status(401).json({
            message: 'Authentication required.'
        });
    }

    const user = db.prepare(
        'SELECT id, is_active, two_factor_enabled, role FROM users WHERE id = ?'
    ).get(req.session.userId);

    if (!user || !user.is_active) {
        return res.status(403).json({
            message: 'Account is inactive.'
        });
    }

    if (!user.two_factor_enabled) {
        return res.status(403).json({
            message: 'Two-Factor Authentication is required.'
        });
    }

    if (user.role !== 'admin') {
        return res.status(403).json({
            message: 'Access denied.'
        });
    }

    next();
}

router.use(adminOnly);

// ADMIN DASHBOARD
router.get('/dashboard', (req, res) => {
    res.status(200).json({
        message: 'Welcome to the Admin Dashboard!',
        userId: req.session.userId,
        role: req.session.role
    });
});

// DEACTIVATE USER
router.patch('/users/:id/deactivate', (req, res) => {
    const userId = Number(req.params.id);

    if (!Number.isInteger(userId) || userId <= 0) {
        return res.status(400).json({
            message: 'Invalid user ID.'
        });
    }

    if (userId === req.session.userId) {
        return res.status(400).json({
            message: 'You cannot deactivate your own account.'
        });
    }

    const user = db.prepare(
        'SELECT id, email, is_active FROM users WHERE id = ?'
    ).get(userId);

    if (!user) {
        return res.status(404).json({
            message: 'User not found.'
        });
    }

    if (!user.is_active) {
        return res.status(409).json({
            message: 'Account is already inactive.'
        });
    }

    db.prepare(
        'UPDATE users SET is_active = 0 WHERE id = ?'
    ).run(userId);

    logSecurityEvent({
        userId: req.session.userId,
        eventType: 'ACCOUNT_DEACTIVATED',
        description: `Admin deactivated account: ${user.email}`,
        ipAddress: req.ip,
        severity: 'HIGH'
    });

    res.status(200).json({
        message: 'Account deactivated successfully.'
    });
});

// REACTIVATE USER
router.patch('/users/:id/reactivate', (req, res) => {
    const userId = Number(req.params.id);

    if (!Number.isInteger(userId) || userId <= 0) {
        return res.status(400).json({
            message: 'Invalid user ID.'
        });
    }

    const user = db.prepare(
        'SELECT id, email, is_active FROM users WHERE id = ?'
    ).get(userId);

    if (!user) {
        return res.status(404).json({
            message: 'User not found.'
        });
    }

    if (user.is_active) {
        return res.status(409).json({
            message: 'Account is already active.'
        });
    }

    db.prepare(
        'UPDATE users SET is_active = 1 WHERE id = ?'
    ).run(userId);

    logSecurityEvent({
        userId: req.session.userId,
        eventType: 'ACCOUNT_REACTIVATED',
        description: `Admin reactivated account: ${user.email}`,
        ipAddress: req.ip,
        severity: 'INFO'
    });

    res.status(200).json({
        message: 'Account reactivated successfully.'
    });
});


// GET ALL REGISTERED USERS
router.get('/users', (req, res) => {
    try {
        const users = db.prepare(`
            SELECT
                id,
                email,
                role,
                is_active,
                two_factor_enabled,
                created_at
            FROM users
            ORDER BY created_at DESC
        `).all();

        res.status(200).json({
            users
        });

    } catch (error) {
        console.error('Error loading users:', error);

        res.status(500).json({
            message: 'Could not load users.'
        });
    }
});


// GET LOGIN ATTEMPTS
router.get('/login-attempts', (req, res) => {
    try {
        const attempts = db.prepare(`
            SELECT
                id,
                email,
                ip_address,
                success,
                attempted_at
            FROM login_attempts
            ORDER BY attempted_at DESC
            LIMIT 50
        `).all();

        res.status(200).json({
            attempts
        });

    } catch (error) {
        console.error('Error loading login attempts:', error);

        res.status(500).json({
            message: 'Could not load login attempts.'
        });
    }
});


// GET SECURITY LOGS
router.get('/security-logs', (req, res) => {
    try {
        const logs = db.prepare(`
            SELECT
                security_logs.id,
                users.email,
                security_logs.event_type,
                security_logs.description,
                security_logs.ip_address,
                security_logs.severity,
                security_logs.created_at
            FROM security_logs
            LEFT JOIN users
                ON security_logs.user_id = users.id
            ORDER BY security_logs.created_at DESC
            LIMIT 50
        `).all();

        res.status(200).json({ logs });

    } catch (error) {
        console.error('Error loading security logs:', error);

        res.status(500).json({
            message: 'Could not load security logs.'
        });
    }
});


module.exports = router;
