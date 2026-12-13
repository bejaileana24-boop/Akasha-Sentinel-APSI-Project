
const db = require('../database/db');

function requireAuth(req, res, next) {
    if (!req.session || !req.session.userId) {
        return res.status(401).json({
            message: 'Authentication required.'
        });
    }

    const user = db.prepare(
        'SELECT is_active FROM users WHERE id = ?'
    ).get(req.session.userId);

    if (!user || !user.is_active) {
        return req.session.destroy(() => {
            res.clearCookie('connect.sid');

            return res.status(403).json({
                message: 'Account is inactive.'
            });
        });
    }

    next();
}

function require2FA(req, res, next) {
    const user = db.prepare(
        'SELECT two_factor_enabled FROM users WHERE id = ?'
    ).get(req.session.userId);

    if (!user || !user.two_factor_enabled) {
        return res.status(403).json({
            message: 'Two-Factor Authentication is required.'
        });
    }

    next();
}

function requireRole(role) {
    return (req, res, next) => {
        if (req.session.role !== role) {
            return res.status(403).json({
                message: 'Access denied. Insufficient permissions.'
            });
        }

        next();
    };
}

module.exports = {
    requireAuth,
    require2FA,
    requireRole
};
