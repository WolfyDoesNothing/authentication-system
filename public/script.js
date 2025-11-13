const passwordInput = document.getElementById("password");
const strengthDiv = document.getElementById("password-strength");
const captchaImg = document.getElementById("captcha-img");
const refreshBtn = document.getElementById("refresh-captcha");
const form = document.getElementById("registerForm");
const messageBox = document.getElementById("message");

// Password strength check
passwordInput.addEventListener("input", () => {
    const pwd = passwordInput.value;
    let strength = "Weak";
    let color = "red";

    let score = 0;
    if (pwd.length >= 8) score++;             // length
    if (/[A-Z]/.test(pwd)) score++;           // uppercase
    if (/[a-z]/.test(pwd)) score++;           // lowercase
    if (/\d/.test(pwd)) score++;              // number
    if (/[\W_]/.test(pwd)) score++;           // symbol

    switch(score) {
        case 5:
            strength = "Very Strong";
            color = "green";
            break;
        case 4:
            strength = "Strong";
            color = "green";
            break;
        case 3:
            strength = "Moderate";
            color = "orange";
            break;
        default:
            strength = "Weak";
            color = "red";
    }

    strengthDiv.textContent = `Password Strength: ${strength}`;
    strengthDiv.style.color = color;
});


// Form submission
        document.getElementById('registerForm').addEventListener('submit', async (e) => {
            e.preventDefault();

            const formData = Object.fromEntries(new FormData(e.target));
            const messageDiv = document.getElementById('message');
            const qrContainer = document.getElementById('qrContainer');

            messageDiv.textContent = "Registering...";
            qrContainer.innerHTML = "";

            try {
                const res = await fetch('/register', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(formData)
                });

                if (!res.ok) {
                    const errorText = await res.text();
                    messageDiv.textContent = errorText || "Registration failed.";
                    messageDiv.style.color = "red";
                    return;
                }

                const data = await res.json();
                messageDiv.textContent = data.message;
                messageDiv.style.color = "green";

                if (data.qr) {
                    qrContainer.innerHTML = `<p>Scan this QR code using Google Authenticator:</p><img src="${data.qr}" alt="QR Code">`;
                }

            } catch (err) {
                messageDiv.textContent = "Error connecting to server: " + err.message;
                messageDiv.style.color = "red";
            }
        });

        // Refresh captcha
        document.getElementById('refresh-captcha').addEventListener('click', () => {
            document.getElementById('captcha-img').src = '/captcha?' + Date.now();
        });

