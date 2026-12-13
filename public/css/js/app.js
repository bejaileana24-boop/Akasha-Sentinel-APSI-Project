
const loginForm = document.getElementById('login-form');
const registerForm = document.getElementById('register-form');
const twofaForm = document.getElementById('twofa-form');

const formTitle = document.getElementById('form-title');
const formDescription = document.getElementById('form-description');
const message = document.getElementById('message');

const showRegisterButton = document.getElementById('show-register');
const showLoginButton = document.getElementById('show-login');
const registerPassword = document.getElementById('register-password');

// PASSWORD REQUIREMENTS
const passwordChecks = [
    { id: 'length-rule', test: p => p.length >= 9 },
    { id: 'special-rule', test: p => /[!@#$%^&*(),.?":{}|<>\_\-+=]/.test(p) },
    { id: 'number-rule', test: p => (p.match(/[0-9]/g) || []).length >= 2 },
    { id: 'uppercase-rule', test: p => /[A-Z]/.test(p) },
    { id: 'lowercase-rule', test: p => /[a-z]/.test(p) }
];

registerPassword.addEventListener('input', () => {
    passwordChecks.forEach(rule => {
        document.getElementById(rule.id)
            .classList.toggle('valid', rule.test(registerPassword.value));
    });
});

// MESSAGE
function showMessage(text, type) {
    message.textContent = text;
    message.className = `message ${type}`;
}

// FORM SWITCHING
function showForm(form, title, description) {
    loginForm.classList.add('hidden');
    registerForm.classList.add('hidden');
    twofaForm.classList.add('hidden');

    form.classList.remove('hidden');

    formTitle.textContent = title;
    formDescription.textContent = description;

    message.textContent = '';
    message.className = 'message';
}

// SWITCH TO REGISTER
showRegisterButton.addEventListener('click', () => {
    showForm(
        registerForm,
        'Create an account!',
        'Join Akasha Sentinel and protect your digital space.'
    );
});

// SWITCH BACK TO LOGIN
showLoginButton.addEventListener('click', () => {
    showForm(
        loginForm,
        'Welcome back!',
        'Enter your credentials to continue.'
    );
});

// REGISTER
registerForm.addEventListener('submit', async (event) => {
    event.preventDefault();

    const email = document.getElementById('register-email').value.trim();
    const password = registerPassword.value;
    const confirmPassword = document.getElementById('confirm-password').value;

    if (password !== confirmPassword) {
        showMessage('Passwords do not match.', 'error');
        return;
    }

    const passwordRules = [
        {
            test: password.length >= 9,
            message: 'Password must have at least 9 characters.'
        },
        {
            test: /[!@#$%^&*(),.?":{}|<>\_\-+=]/.test(password),
            message: 'Password must contain a special character.'
        },
        {
            test: (password.match(/[0-9]/g) || []).length >= 2,
            message: 'Password must contain at least two numbers.'
        },
        {
            test: /[A-Z]/.test(password),
            message: 'Password must contain an uppercase letter.'
        },
        {
            test: /[a-z]/.test(password),
            message: 'Password must contain a lowercase letter.'
        }
    ];

    const failedRule = passwordRules.find(rule => !rule.test);

    if (failedRule) {
        showMessage(failedRule.message, 'error');
        return;
    }

    try {
        const response = await fetch('/auth/register', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            credentials: 'same-origin',
            body: JSON.stringify({ email, password })
        });

        const data = await response.json();

        if (!response.ok) {
            showMessage(data.message || 'Registration failed.', 'error');
            return;
        }

        document.getElementById('email').value = email;
        registerForm.reset();

        passwordChecks.forEach(rule => {
            document.getElementById(rule.id).classList.remove('valid');
        });

        showForm(
            loginForm,
            'Welcome back!',
            'Your account was created. You can now log in.'
        );

        showMessage('Registration successful! Please log in.', 'success');

    } catch (error) {
        console.error('Registration error:', error);
        showMessage('Could not connect to the server.', 'error');
    }
});

// LOGIN
loginForm.addEventListener('submit', async (event) => {
    event.preventDefault();

    const email = document.getElementById('email').value.trim();
    const password = document.getElementById('password').value;

    try {
        const response = await fetch('/auth/login', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            credentials: 'same-origin',
            body: JSON.stringify({ email, password })
        });

        const data = await response.json();

        if (!response.ok) {
            showMessage(data.message, 'error');
            return;
        }

        if (data.twoFactorRequired) {
            showForm(
                twofaForm,
                'One more step!',
                'Enter the 6-digit code from your authenticator app.'
            );

            showMessage('Password accepted. 2FA required.', 'success');
            return;
        }

        // First-time 2FA setup
if (data.twoFactorSetupRequired) {
    window.location.href = '/twofa-setup.html';
    return;
}

// Normal redirect after authentication
showMessage('Login successful!', 'success');

if (data.user.role === 'admin') {
    window.location.href = '/admin.html';
} else {
    window.location.href = '/home.html';
}

    } catch (error) {
        console.error('Login error:', error);
        showMessage('Could not connect to the server.', 'error');
    }
});

// VERIFY TWO-FACTOR AUTHENTICATION
twofaForm.addEventListener('submit', async (event) => {
    event.preventDefault();

    const token = document.getElementById('token').value.trim();

    try {
        const response = await fetch('/auth/verify-2fa', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            credentials: 'same-origin',
            body: JSON.stringify({ token })
        });

        const data = await response.json();

        if (!response.ok) {
            showMessage(data.message, 'error');
            return;
        }

        showMessage('Authentication successful!', 'success');

        // REDIRECT BASED ON USER ROLE
        if (data.user.role === 'admin') {
            window.location.href = '/admin.html';
        } else {
            window.location.href = '/home.html';
        }

    } catch (error) {
        console.error('2FA error:', error);
        showMessage('Could not connect to the server.', 'error');
    }
});
