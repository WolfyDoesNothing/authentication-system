++Setup++

Requirements--

-Node.js, v16 or later

-npm (Node package manager)

Tech Stack
Node.js | Express | SQLite | HTML | CSS | JavaScript

How to Run
----------------------------------------
1. Clone this repository  
2. Run `npm install`  
3. Start the server using `node app.js`  
4. Open `http://localhost:3000` in your browser  

Features
- User registration and login with **bcrypt** password hashing  
- **CAPTCHA** protection for bot prevention  
- **Two-Factor Authentication (2FA)** via email and TOTP  
- Account lockout after failed attempts  
- SQL injection prevention with prepared statements
  
""
Register a new user with username, email, password, and CAPTCHA.

Scan the QR code using Google Authenticator or similar MFA app.

Login using your password and the MFA codes.

Password can be change in the “Change Password” page.
                                                         ""
