const mongoose = require("mongoose");
const User = require("./models/User");

mongoose.connect("mongodb://localhost:27017/secure_login").then(async () => {
    console.log("Connected to MongoDB -> secure_login");
    console.log("-------------------------------------------------");
    console.log("Fetching all registered users...");
    console.log("-------------------------------------------------\n");

    const users = await User.find({}, { username: 1, password: 1, _id: 0 });
    
    if (users.length === 0) {
        console.log("No users found in the database. Please register a user first!");
    } else {
        users.forEach(user => {
            console.log(` Username: ${user.username}`);
            console.log(` Hashed Password: ${user.password}`);
            console.log("\n-------------------------------------------------");
        });
    }

    mongoose.connection.close();
}).catch(err => {
    console.error("Database connection error:", err);
});
