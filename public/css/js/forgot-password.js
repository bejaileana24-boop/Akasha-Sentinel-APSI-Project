
const forgotForm = document.getElementById('forgot-form');
const message = document.getElementById('message');

forgotForm.addEventListener('submit', async (event) => {
    event.preventDefault();

    const email = document.getElementById('email').value.trim();

    try {
        const response = await fetch('/auth/forgot-password', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            credentials: 'same-origin',
            body: JSON.stringify({ email })
        });

        const data = await response.json();

        message.textContent = data.message;
        message.className = 'message success';

    } catch (error) {
        console.error('Forgot password error:', error);

        message.textContent = 'Could not connect to the server.';
        message.className = 'message error';
    }
});
