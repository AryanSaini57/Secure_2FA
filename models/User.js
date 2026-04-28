const mongoose = require("mongoose");

const userSchema = new mongoose.Schema({
  username: String,
  password: String,
  loginAttempts: { type: Number, default: 0 },
  lockUntil: Date,
  twoFASecret: String
});

module.exports = mongoose.model("User", userSchema);
