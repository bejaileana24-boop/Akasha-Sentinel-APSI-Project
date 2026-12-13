
const express = require('express');
const { authenticator } = require('otplib');
const QRCode = require('qrcode');
const db = require('../database/db');

const {
    requireAuth,
    requireRole
} = require('../middleware/authMiddleware');

const logSecurityEvent = require('../middleware/securityLogger');

const router = express.Router();


// GENERATE 2FA SECRET AND QR CODE
router.post('/setup', requireAuth, async (req, res) => {
    try {
        const user = db.prepare(
            'SELECT id, email, two_factor_enabled FROM users WHERE id = ?'
        ).get(req.session.userId);

        if (!user) {
            return res.status(404).json({
                message: 'User not found.'
            });
        }

        if (user.two_factor_enabled) {
            return res.status(409).json({
                message: 'Two-Factor Authentication is already enabled.'
            });
        }

        const secret = authenticator.generateSecret();

        const otpauth = authenticator.keyuri(
            user.email,
            'Akasha Sentinel',
            secret
        );

        const qrCode = await QRCode.toDataURL(otpauth);

        // Save secret temporarily; 2FA is not enabled yet
        db.prepare(
            'UPDATE users SET two_factor_secret = ? WHERE id = ?'
        ).run(secret, user.id);

        res.status(200).json({
            message: 'Scan this QR code with your authenticator app.',
            qrCode: qrCode
        });

    } catch (error) {
        console.error('2FA setup error:', error);

        res.status(500).json({
            message: 'Could not set up Two-Factor Authentication.'
        });
    }
});


// VERIFY CODE AND ENABLE 2FA
router.post('/verify-setup', requireAuth, (req, res) => {
    try {
        const { token } = req.body;

        if (!token) {
            return res.status(400).json({
                message: 'Authentication code is required.'
            });
        }

        const user = db.prepare(
            'SELECT two_factor_secret, two_factor_enabled, role FROM users WHERE id = ?'
        ).get(req.session.userId);

        if (!user || !user.two_factor_secret) {
            return res.status(400).json({
                message: 'Please set up 2FA first.'
            });
        }

        if (user.two_factor_enabled) {
            return res.status(409).json({
                message: 'Two-Factor Authentication is already enabled.'
            });
        }

        const isValid = authenticator.verify({
            token: String(token),
            secret: user.two_factor_secret
        });

        if (!isValid) {
            logSecurityEvent({
                userId: req.session.userId,
                eventType: 'TWO_FACTOR_SETUP_FAILED',
                description: 'Invalid code entered during 2FA setup.',
                ipAddress: req.ip,
                severity: 'WARNING'
            });

            return res.status(401).json({
                message: 'Invalid authentication code.'
            });
        }

        db.prepare(
            'UPDATE users SET two_factor_enabled = 1 WHERE id = ?'
        ).run(req.session.userId);

        logSecurityEvent({
            userId: req.session.userId,
            eventType: 'TWO_FACTOR_ENABLED',
            description: 'Two-Factor Authentication enabled successfully.',
            ipAddress: req.ip,
            severity: 'INFO'
        });

       res.status(200).json({
            message: 'Two-Factor Authentication enabled successfully!',
            user: {
            role: user.role
            }
       });

    } catch (error) {
        console.error('2FA verification error:', error);

        res.status(500).json({
            message: 'Could not verify authentication code.'
        });
    }
});

module.exports = router;
