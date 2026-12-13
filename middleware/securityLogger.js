
const db = require('../database/db');

function logSecurityEvent({
    userId = null,
    eventType,
    description,
    ipAddress = 'unknown',
    severity = 'INFO'
}) {
    try {
        db.prepare(`
            INSERT INTO security_logs
            (user_id, event_type, description, ip_address, severity)
            VALUES (?, ?, ?, ?, ?)
        `).run(
            userId,
            eventType,
            description,
            ipAddress,
            severity
        );
    } catch (error) {
        console.error('Security logging error:', error);
    }
}

module.exports = logSecurityEvent;
