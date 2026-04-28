const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcrypt");
const session = require("express-session");
const bodyParser = require("body-parser");
const rateLimit = require("express-rate-limit");
const path = require("path");
const speakeasy = require("speakeasy");
const QRCode = require("qrcode");

const User = require("./models/User");

const app = express();

// middleware
app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

app.use(session({
  secret: "secretkey",
  resave: false,
  saveUninitialized: true
}));

// DB connect
mongoose.connect("mongodb://localhost:27017/secure_login")
.then(() => {
  console.log("MongoDB Connected");

  app.listen(3000, () => {
    console.log("Server running on http://localhost:3000");
  });
})
.catch(err => console.log(err));

// rate limit
const limiter = rateLimit({
  windowMs: 1 * 60 * 1000,
  max: 5,
  message: "Too many login attempts, please try again later."
});

app.use("/login", limiter); // Apply IP-based rate limiting to login route
const MAX_ATTEMPTS = 5;
const LOCK_TIME = 5 * 60 * 1000;
// Routes
app.get('/', (req, res) => {
    res.redirect('/login.html');
});

app.get('/login', (req, res) => {
    res.redirect('/login.html');
});

app.get('/register', (req, res) => {
    res.redirect('/register.html');
});

app.post('/register', async (req, res) => {
    try {
        const { username, password } = req.body;
        
        // Ensure user doesn't already exist
        const existingUser = await User.findOne({ username });
        if (existingUser) {
            return res.send("User already exists. <a href='/login.html'>Go to login</a>");
        }

        // Hash password with bcrypt
        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);

        // Save user
        const newUser = new User({
            username,
            password: hashedPassword
        });

        await newUser.save();
        res.redirect('/login.html');
    } catch (err) {
        console.error(err);
        res.status(500).send("Server error");
    }
});

app.post('/login', async (req, res) => {
    try {
        const { username, password } = req.body;

        // Find user
        const user = await User.findOne({ username });
        if (!user) {
            return res.send("Invalid credentials. <a href='/login.html'>Try again</a>");
        }

        // Account Lockout Check
        if (user.lockUntil && user.lockUntil > Date.now()) {
            return res.send("Account is temporarily locked due to too many failed login attempts. Please try again later. <a href='/login.html'>Go back</a>");
        }

        // Check password
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            // Increment failed attempts
            user.loginAttempts += 1;
            
            // Lock account if max attempts reached
            if (user.loginAttempts >= MAX_ATTEMPTS) {
                user.lockUntil = Date.now() + LOCK_TIME;
            }
            await user.save();
            
            return res.send("Invalid credentials. <a href='/login.html'>Try again</a>");
        }

        // Login successful: Reset lockout fields
        user.loginAttempts = 0;
        user.lockUntil = undefined;
        await user.save();

        req.session.pendingUserId = user._id;

        if (!user.twoFASecret) {
            res.redirect('/setup-2fa');
        } else {
            res.redirect('/verify-2fa.html');
        }
    } catch (err) {
        console.error(err);
        res.status(500).send("Server error");
    }
});

app.get('/logout', (req, res) => {
    req.session.destroy();
    res.redirect('/login.html');
});

// 2FA Routes
app.get('/setup-2fa', async (req, res) => {
    if (!req.session.pendingUserId) return res.redirect('/login.html');
    
    try {
        const user = await User.findById(req.session.pendingUserId);
        if (user.twoFASecret) return res.redirect('/verify-2fa.html');

        const secret = speakeasy.generateSecret({ length: 20 });
        user.twoFASecret = secret.base32;
        await user.save();

        QRCode.toDataURL(secret.otpauth_url, (err, data_url) => {
            res.send(`
                <!DOCTYPE html>
                <html>
                <head>
                    <title>Setup 2FA</title>
                    <link rel="stylesheet" href="style.css">
                </head>
                <body>
                    <div class="container text-center">
                        <h2>Setup 2FA</h2>
                        <div class="box-info">
                            <p>Scan this QR code with Google Authenticator:</p>
                            <img src="${data_url}" alt="QR Code">
                            <p>Or manual secret: <br><strong>${secret.base32}</strong></p>
                        </div>
                        <a href="/verify-2fa.html" style="text-decoration:none;"><button>Continue to Login</button></a>
                    </div>
                </body>
                </html>
            `);
        });
    } catch (err) {
        res.status(500).send("Error setting up 2FA");
    }
});

app.post('/verify-2fa', async (req, res) => {
    if (!req.session.pendingUserId) return res.redirect('/login.html');

    const { token } = req.body;
    try {
        const user = await User.findById(req.session.pendingUserId);
        if (!user.twoFASecret) return res.redirect('/setup-2fa');

        const verified = speakeasy.totp.verify({
            secret: user.twoFASecret,
            encoding: 'base32',
            token: token,
            window: 1 // strict verification window to prevent replay
        });

        if (verified) {
            req.session.userId = user._id;
            req.session.pendingUserId = null;
            res.redirect('/dashboard.html');
        } else {
            res.send("Invalid or Expired OTP! <a href='/verify-2fa.html'>Try again</a>");
        }
    } catch (err) {
        res.status(500).send("Verification error");
    }
});
