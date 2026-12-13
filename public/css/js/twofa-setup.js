const qrImage = document.getElementById('qr-image');
const qrLoading = document.getElementById('qr-loading');
const setupForm = document.getElementById('setup-form');
const tokenInput = document.getElementById('token');
const message = document.getElementById('message');

async function generateQRCode() {
    try {
        const response = await fetch('/2fa/setup', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            }
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.message);
        }

        qrImage.src = data.qrCode;
        qrImage.classList.remove('hidden');
        qrLoading.classList.add('hidden');

    } catch (error) {
        qrLoading.textContent = error.message;
    }
}

setupForm.addEventListener('submit', async (event) => {
    event.preventDefault();

    const token = tokenInput.value.trim();

    if (!/^\d{6}$/.test(token)) {
        message.textContent = 'Enter a valid 6-digit code.';
        return;
    }

    try {
        const response = await fetch('/2fa/verify-setup', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ token })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.message);
        }

        message.textContent = data.message;

        if (data.user.role === 'admin') {
            window.location.href = '/admin.html';
        } else {
            window.location.href = '/home.html';
        }

    } catch (error) {
        message.textContent = error.message;
    }
});

generateQRCode();