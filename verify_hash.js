const bcrypt = require("bcrypt");

// Instructions:
// 1. Run view_db.js first to get your hashed password.
// 2. Paste the plaintext password you used below:
const plainTextPassword = "MySecretPassword123!"; 

// 3. Paste the long hashed password that was printed in view_db.js:
const hashFromDatabase = "$2b$10$YourGeneratedHashWillGoRightHere"; 

async function verifyPassword() {
    if (hashFromDatabase === "$2b$10$YourGeneratedHashWillGoRightHere") {
        console.log("⚠️ Please edit verify_hash.js and replace the dummy values with your actual password and hash!");
        return;
    }

    console.log(`Verifying password: "${plainTextPassword}" against hash: "${hashFromDatabase}"\n`);
    
    try {
        const isMatch = await bcrypt.compare(plainTextPassword, hashFromDatabase);

        if (isMatch) {
            console.log("✅ SUCCESS!");
            console.log("The plaintext password matches the bcrypt hash! Verification passed.");
        } else {
            console.log("❌ FAILED!");
            console.log("The plaintext password does NOT match the hash. Verification failed.");
        }
    } catch (err) {
        console.error("Error during verification:", err.message);
    }
}

verifyPassword();
