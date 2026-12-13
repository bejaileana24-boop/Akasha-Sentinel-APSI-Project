
const express = require('express');
const argon2 = require('argon2');
const { authenticator } = require('otplib');
const db = require('../database/db');
const logSecurityEvent = require('../middleware/securityLogger');

const crypto = require('crypto');
const nodemailer = require('nodemailer');

const router = express.Router();


const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS
    }
});

// REGISTER
router.post('/register', async (req, res) => {
    try {
        const { email, password } = req.body;

        const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS
    }
});

        if (!email || !password) {
            return res.status(400).json({
                message: 'Email and password are required.'
            });
        }

        const normalizedEmail = email.trim().toLowerCase();

       if (
    password.length < 9 ||
    !/[!@#$%^&*(),.?":{}|<>_\-+=]/.test(password) ||
    (password.match(/[0-9]/g) || []).length < 2 ||
    !/[A-Z]/.test(password) ||
    !/[a-z]/.test(password)
) {
    return res.status(400).json({
        message: 'Password must have at least 9 characters, one special character, two numbers, one uppercase letter and one lowercase letter.'
    });
}

        const existingUser = db.prepare(
            'SELECT id FROM users WHERE email = ?'
        ).get(normalizedEmail);

        if (existingUser) {
            return res.status(409).json({
                message: 'Email already registered.'
            });
        }

        const passwordHash = await argon2.hash(password);

        db.prepare(
            'INSERT INTO users (email, password_hash) VALUES (?, ?)'
        ).run(normalizedEmail, passwordHash);

        res.status(201).json({
            message: 'Registration successful!'
        });

    } catch (error) {
        console.error('Registration error:', error);

        res.status(500).json({
            message: 'Registration failed.'
        });
    }
});



// LOGIN - STEP 1: EMAIL AND PASSWORD
router.post('/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({
                message: 'Email and password are required.'
            });
        }

        const normalizedEmail = email.trim().toLowerCase();

        // Check failed login attempts
        const failedAttempts = db.prepare(`
            SELECT COUNT(*) AS total
            FROM login_attempts
            WHERE email = ?
            AND success = 0
            AND attempted_at >= datetime('now', '-15 minutes')
        `).get(normalizedEmail);

        if (failedAttempts.total >= 5) {
            logSecurityEvent({
                eventType: 'BRUTE_FORCE_DETECTED',
                description: 'Too many failed login attempts for this email.',
                ipAddress: req.ip,
                severity: 'HIGH'
            });

            return res.status(429).json({
                message: 'Too many failed login attempts. Try again in 15 minutes.'
            });
        }

        // Find user
        const user = db.prepare(
            'SELECT * FROM users WHERE email = ?'
        ).get(normalizedEmail);

        if (!user) {
            db.prepare(`
                INSERT INTO login_attempts (email, ip_address, success)
                VALUES (?, ?, 0)
            `).run(normalizedEmail, req.ip);

            logSecurityEvent({
                eventType: 'LOGIN_FAILED',
                description: 'Login attempt with an unknown email.',
                ipAddress: req.ip,
                severity: 'WARNING'
            });

            return res.status(401).json({
                message: 'Invalid email or password.'
            });
        }

        // Verify password
        const passwordValid = await argon2.verify(
            user.password_hash,
            password
        );

        if (!passwordValid) {
            db.prepare(`
                INSERT INTO login_attempts (email, ip_address, success)
                VALUES (?, ?, 0)
            `).run(normalizedEmail, req.ip);

            logSecurityEvent({
                userId: user.id,
                eventType: 'LOGIN_FAILED',
                description: 'Incorrect password entered.',
                ipAddress: req.ip,
                severity: 'WARNING'
            });

            return res.status(401).json({
                message: 'Invalid email or password.'
            });
        }

        // Check account status
        if (!user.is_active) {
            logSecurityEvent({
                userId: user.id,
                eventType: 'INACTIVE_ACCOUNT_LOGIN',
                description: 'Login attempted on an inactive account.',
                ipAddress: req.ip,
                severity: 'HIGH'
            });

            return res.status(403).json({
                message: 'Account is inactive.'
            });
        }

        // If 2FA is enabled, require an authentication code
        if (user.two_factor_enabled) {
            return req.session.regenerate((err) => {
                if (err) {
                    return res.status(500).json({
                        message: 'Could not create login session.'
                    });
                }

                req.session.pending2FAUserId = user.id;

                req.session.save((saveError) => {
                    if (saveError) {
                        return res.status(500).json({
                            message: 'Could not save login session.'
                        });
                    }

                    return res.status(200).json({
                        message: 'Password accepted. Authentication code required.',
                        twoFactorRequired: true
                    });
                });
            });
        }

        // Normal login if 2FA is not enabled
        completeLogin(req, res, user);

    } catch (error) {
        console.error('Login error:', error);

        res.status(500).json({
            message: 'Login failed.'
        });
    }
});


// LOGIN - STEP 2: VERIFY 2FA CODE
router.post('/verify-2fa', (req, res) => {
    try {
        const { token } = req.body;

        if (!token) {
            return res.status(400).json({
                message: 'Authentication code is required.'
            });
        }

        const pendingUserId = req.session.pending2FAUserId;

        if (!pendingUserId) {
            return res.status(401).json({
                message: 'Please log in with your password first.'
            });
        }

        const user = db.prepare(
            'SELECT * FROM users WHERE id = ?'
        ).get(pendingUserId);

        if (!user || !user.is_active || !user.two_factor_enabled) {
            return res.status(403).json({
                message: 'Account cannot complete authentication.'
            });
        }

        const isValid = authenticator.verify({
            token: String(token),
            secret: user.two_factor_secret
        });

        if (!isValid) {
            logSecurityEvent({
                userId: user.id,
                eventType: 'TWO_FACTOR_LOGIN_FAILED',
                description: 'Invalid authentication code during login.',
                ipAddress: req.ip,
                severity: 'WARNING'
            });

            return res.status(401).json({
                message: 'Invalid authentication code.'
            });
        }

        completeLogin(req, res, user);

    } catch (error) {
        console.error('2FA login error:', error);

        res.status(500).json({
            message: 'Two-Factor Authentication failed.'
        });
    }
});


// COMPLETE LOGIN AND CREATE AUTHENTICATED SESSION
function completeLogin(req, res, user) {
    req.session.regenerate((err) => {
        if (err) {
            console.error('Session error:', err);

            return res.status(500).json({
                message: 'Could not create session.'
            });
        }

        req.session.userId = user.id;
        req.session.role = user.role;

        db.prepare(`
            INSERT INTO login_attempts (email, ip_address, success)
            VALUES (?, ?, 1)
        `).run(user.email, req.ip);

        logSecurityEvent({
            userId: user.id,
            eventType: 'LOGIN_SUCCESS',
            description: 'User logged in successfully.',
            ipAddress: req.ip,
            severity: 'INFO'
        });

        req.session.save((saveError) => {
            if (saveError) {
                console.error('Session save error:', saveError);

                return res.status(500).json({
                    message: 'Could not save session.'
                });
            }

          res.status(200).json({
             message: 'Login successful!',
             twoFactorSetupRequired: !user.two_factor_enabled,
             user: {
                      id: user.id,
                     email: user.email,
                     role: user.role
                    }
            });
        });
    });
}


// LOGOUT
router.post('/logout', (req, res) => {
    const userId = req.session.userId;

    if (userId) {
        logSecurityEvent({
            userId: userId,
            eventType: 'LOGOUT',
            description: 'User logged out.',
            ipAddress: req.ip,
            severity: 'INFO'
        });
    }

    req.session.destroy((err) => {
        if (err) {
            return res.status(500).json({
                message: 'Logout failed.'
            });
        }

        res.clearCookie('connect.sid');

        res.status(200).json({
            message: 'Logout successful!'
        });
    });
});

router.post('/forgot-password', async (req, res) => {
    try {
        const email = req.body.email?.trim().toLowerCase();

        if (!email) {
            return res.status(400).json({
                message: 'Please enter your email.'
            });
        }

        const genericMessage =
            'If an account exists with this email, a reset link has been sent.';

        const user = db.prepare(
            'SELECT id, email FROM users WHERE email = ?'
        ).get(email);

        // Nu dezvaluim daca adresa exista in baza de date.
        if (!user) {
            return res.json({ message: genericMessage });
        }

        const token = crypto.randomBytes(32).toString('hex');

        const tokenHash = crypto
            .createHash('sha256')
            .update(token)
            .digest('hex');

        const expiresAt = new Date(
            Date.now() + 15 * 60 * 1000
        ).toISOString();

        // Invalideaza tokenurile anterioare ale utilizatorului.
        db.prepare(`
            UPDATE password_resets
            SET used = 1
            WHERE user_id = ? AND used = 0
        `).run(user.id);

        db.prepare(`
            INSERT INTO password_resets
            (user_id, token_hash, expires_at)
            VALUES (?, ?, ?)
        `).run(user.id, tokenHash, expiresAt);

        const resetLink =
            `${process.env.APP_URL}/reset-password.html?token=${token}`;

        await transporter.sendMail({
            from: process.env.EMAIL_USER,
            to: user.email,
            subject: 'Akasha Sentinel - Password Reset',
            text: `You requested a password reset.

Use this link to create a new password:
${resetLink}

This link expires in 15 minutes.

If you did not request this, ignore this email.`
        });

        return res.json({ message: genericMessage });

    } catch (error) {
        console.error('Forgot password error:', error);

        return res.status(500).json({
            message: 'Could not process your request.'
        });
    }
});

    router.post('/reset-password', async (req, res) => {
    try {
        const { token, password } = req.body;

        if (!token || !password) {
            return res.status(400).json({
                message: 'Missing token or password.'
            });
        }

        const validPassword =
            password.length >= 9 &&
            /[!@#$%^&*(),.?":{}|<>_\-+=]/.test(password) &&
            (password.match(/[0-9]/g) || []).length >= 2 &&
            /[A-Z]/.test(password) &&
            /[a-z]/.test(password);

        if (!validPassword) {
            return res.status(400).json({
                message: 'Password does not meet the security requirements.'
            });
        }

        const tokenHash = crypto
            .createHash('sha256')
            .update(token)
            .digest('hex');

        const reset = db.prepare(`
            SELECT * FROM password_resets
            WHERE token_hash = ?
            AND used = 0
            AND datetime(expires_at) > datetime('now')
        `).get(tokenHash);

        if (!reset) {
            return res.status(400).json({
                message: 'Invalid or expired reset link.'
            });
        }

        const passwordHash = await argon2.hash(password);

        // Salveaza parola si invalideaza toate tokenurile utilizatorului.
        const updatePassword = db.transaction(() => {
            db.prepare(`
                UPDATE users
                SET password_hash = ?
                WHERE id = ?
            `).run(passwordHash, reset.user_id);

            db.prepare(`
                UPDATE password_resets
                SET used = 1
                WHERE user_id = ?
            `).run(reset.user_id);
        });

        updatePassword();

        return res.json({
            message: 'Password reset successful. You can now log in.'
        });

    } catch (error) {
        console.error('Reset password error:', error);

        return res.status(500).json({
            message: 'Could not reset password.'
        });
    }
});

module.exports = router;