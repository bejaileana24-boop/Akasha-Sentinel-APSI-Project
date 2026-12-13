
const message = document.getElementById('dashboard-message');
const dashboardContent = document.getElementById('dashboard-content');

// LOAD DASHBOARD
async function loadDashboard() {
    try {
        const response = await fetch('/admin/dashboard');
        const data = await response.json();

        if (!response.ok) {
            window.location.href = '/';
            return;
        }

        document.getElementById('admin-id').textContent = data.userId;
        document.getElementById('admin-role').textContent = data.role;

        message.textContent = 'Dashboard loaded successfully.';
        message.className = 'message success';

        dashboardContent.classList.remove('hidden');

        await Promise.all([
            loadUsers(),
            loadLoginAttempts(),
            loadSecurityLogs()
        ]);

    } catch (error) {
        console.error('Dashboard error:', error);
        message.textContent = 'Could not load dashboard.';
        message.className = 'message error';
    }
}

// LOAD USERS
async function loadUsers() {
    const tableBody = document.getElementById('users-table-body');

    try {
        const response = await fetch('/admin/users');
        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.message);
        }

        const users = data.users;

        // UPDATE USER STATISTICS
        const total = users.length;
        const active = users.filter(user => user.is_active).length;
        const inactive = total - active;
        const twoFA = users.filter(user => user.two_factor_enabled).length;

        document.getElementById('stat-total').textContent = total;
        document.getElementById('stat-active').textContent = active;
        document.getElementById('stat-inactive').textContent = inactive;
        document.getElementById('stat-2fa').textContent = twoFA;

        tableBody.replaceChildren();

        if (users.length === 0) {
            const row = tableBody.insertRow();
            const cell = row.insertCell();
            cell.colSpan = 6;
            cell.textContent = 'No users registered.';
            return;
        }

        users.forEach(user => {
            const row = tableBody.insertRow();

            const values = [
                user.id,
                user.email,
                user.role,
                user.is_active ? 'ACTIVE' : 'INACTIVE',
                user.two_factor_enabled ? 'ENABLED' : 'DISABLED'
            ];

            values.forEach((value, index) => {
                const cell = row.insertCell();
                cell.textContent = value;

                if (index === 3) {
                    cell.className = user.is_active
                        ? 'status-active'
                        : 'status-inactive';
                }
            });

            // ACTION BUTTON
            const actionCell = row.insertCell();
            const button = document.createElement('button');

            button.className = user.is_active
                ? 'user-action deactivate-button'
                : 'user-action reactivate-button';

            button.textContent = user.is_active
                ? 'DEACTIVATE'
                : 'REACTIVATE';

            // PREVENT ADMIN FROM DEACTIVATING OWN ACCOUNT
            if (
                user.id === Number(document.getElementById('admin-id').textContent)
                && user.is_active
            ) {
                button.disabled = true;
                button.title = 'You cannot deactivate your own account.';
            } else {
                button.addEventListener('click', () => {
                    updateUserStatus(user.id, user.is_active);
                });
            }

            actionCell.appendChild(button);
        });

    } catch (error) {
        console.error('Users error:', error);

        tableBody.replaceChildren();

        const row = tableBody.insertRow();
        const cell = row.insertCell();
        cell.colSpan = 6;
        cell.textContent = 'Could not load users.';
    }
}

// DEACTIVATE / REACTIVATE
async function updateUserStatus(userId, isActive) {
    const action = isActive ? 'deactivate' : 'reactivate';

    const confirmed = confirm(
        `Are you sure you want to ${action} this account?`
    );

    if (!confirmed) return;

    try {
        const response = await fetch(
            `/admin/users/${userId}/${action}`,
            {
                method: 'PATCH'
            }
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.message);
        }

        message.textContent = data.message;
        message.className = 'message success';

        await loadUsers();

    } catch (error) {
        message.textContent = error.message;
        message.className = 'message error';
    }
}

// LOAD LOGIN ATTEMPTS
async function loadLoginAttempts() {
    const tableBody = document.getElementById('login-attempts-body');

    try {
        const response = await fetch('/admin/login-attempts');
        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.message);
        }

        const attempts = data.attempts;

        // UPDATE FAILED LOGIN STATISTIC
        const failedAttempts = attempts.filter(
            attempt => Number(attempt.success) === 0
        ).length;

        document.getElementById('stat-failed').textContent = failedAttempts;

        tableBody.replaceChildren();

        if (attempts.length === 0) {
            const row = tableBody.insertRow();
            const cell = row.insertCell();
            cell.colSpan = 4;
            cell.textContent = 'No login attempts recorded.';
            return;
        }

        attempts.forEach(attempt => {
            const row = tableBody.insertRow();

            const values = [
                attempt.email,
                attempt.ip_address || 'Unknown',
                attempt.attempted_at || 'Unknown'
            ];

            values.forEach(value => {
                const cell = row.insertCell();
                cell.textContent = value;
            });

            const resultCell = row.insertCell();
            const success = Number(attempt.success) === 1;

            resultCell.textContent = success ? 'SUCCESS' : 'FAILED';
            resultCell.className = success
                ? 'login-success'
                : 'login-failed';
        });

    } catch (error) {
        console.error('Login attempts error:', error);

        document.getElementById('stat-failed').textContent = '--';

        tableBody.replaceChildren();

        const row = tableBody.insertRow();
        const cell = row.insertCell();
        cell.colSpan = 4;
        cell.textContent = 'Could not load login attempts.';
    }
}

// LOAD SECURITY LOGS
async function loadSecurityLogs() {
    const tableBody = document.getElementById('security-logs-body');

    try {
        const response = await fetch('/admin/security-logs');
        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.message);
        }

        const logs = data.logs;

        // UPDATE HIGH SEVERITY STATISTIC
        const highSeverity = logs.filter(
            log => String(log.severity).toUpperCase() === 'HIGH'
        ).length;

        document.getElementById('stat-high').textContent = highSeverity;

        tableBody.replaceChildren();

        if (logs.length === 0) {
            const row = tableBody.insertRow();
            const cell = row.insertCell();
            cell.colSpan = 6;
            cell.textContent = 'No security events recorded.';
            return;
        }

        logs.forEach(log => {
            const row = tableBody.insertRow();

            const values = [
                log.email || 'Unknown user',
                log.event_type,
                log.description,
                log.ip_address || 'Unknown',
                log.severity,
                log.created_at || 'Unknown'
            ];

            values.forEach((value, index) => {
                const cell = row.insertCell();
                cell.textContent = value;

                if (index === 4) {
                    cell.className =
                        `severity-${String(log.severity).toLowerCase()}`;
                }
            });
        });

    } catch (error) {
        console.error('Security logs error:', error);

        document.getElementById('stat-high').textContent = '--';

        tableBody.replaceChildren();

        const row = tableBody.insertRow();
        const cell = row.insertCell();
        cell.colSpan = 6;
        cell.textContent = 'Could not load security logs.';
    }
}

// LOGOUT
document.getElementById('logout-button').addEventListener('click', async () => {
    try {
        const response = await fetch('/auth/logout', {
            method: 'POST'
        });

        if (response.ok) {
            window.location.href = '/';
        }
    } catch (error) {
        console.error('Logout error:', error);
    }
});

// START DASHBOARD
loadDashboard();
