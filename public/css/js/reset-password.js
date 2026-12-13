
const resetForm = document.getElementById('reset-form');
const message = document.getElementById('message');
const passwordInput = document.getElementById('password');

const passwordChecks = [
    { id: 'length-rule', test: p => p.length >= 9 },
    { id: 'special-rule', test: p => /[!@#$%^&*(),.?":{}|<>_\-+=]/.test(p) },
    { id: 'number-rule', test: p => (p.match(/[0-9]/g) || []).length >= 2 },
    { id: 'uppercase-rule', test: p => /[A-Z]/.test(p) },
    { id: 'lowercase-rule', test: p => /[a-z]/.test(p) }
];

passwordInput.addEventListener('input', () => {
    passwordChecks.forEach(rule => {
        document.getElementById(rule.id)
            .classList.toggle('valid', rule.test(passwordInput.value));
    });
});

resetForm.addEventListener('submit', async (event) => {
    event.preventDefault();

    const password = passwordInput.value;
    const confirmPassword =
        document.getElementById('confirm-password').value;

    if (password !== confirmPassword) {
        message.textContent = 'Passwords do not match.';
        message.className = 'message error';
        return;
    }

    const token = new URLSearchParams(window.location.search)
        .get('token');

    if (!token) {
        message.textContent = 'Invalid reset link.';
        message.className = 'message error';
        return;
    }

    try {
        const response = await fetch('/auth/reset-password', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            credentials: 'same-origin',
            body: JSON.stringify({ token, password })
        });

        const data = await response.json();

        message.textContent = data.message;
        message.className = response.ok
            ? 'message success'
            : 'message error';

        if (response.ok) {
            resetForm.reset();

            passwordChecks.forEach(rule => {
                document.getElementById(rule.id)
                    .classList.remove('valid');
            });
        }

    } catch (error) {
        console.error('Reset password error:', error);

        message.textContent = 'Could not connect to the server.';
        message.className = 'message error';
    }
});
