import express from "express";
import cors from "cors";
import helmet from "helmet";
import morgan from "morgan";
import { Pool } from "pg";
import twilio from "twilio";
import dotenv from "dotenv";
import rateLimit from "express-rate-limit";
import validator from "validator";

dotenv.config();

const app = express();

// Database connection
const pool = new Pool({
  connectionString: process.env.NEON_DATABASE_URL,
  ssl: {
    rejectUnauthorized: false
  }
});

// Twilio client
const twilioClient = twilio(
  process.env.TWILIO_ACCOUNT_SID,
  process.env.TWILIO_AUTH_TOKEN
);

// Middleware
app.use(cors());
app.use(helmet());
app.use(morgan("common"));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Rate limiting
const otpLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5, // limit each IP to 5 OTP requests per windowMs
  message: { error: "Too many OTP requests, please try again later." }
});

const generalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // limit each IP to 100 requests per windowMs
  message: { error: "Too many requests, please try again later." }
});

app.use(generalLimiter);
    
// In-memory OTP storage (use Redis in production)
const otpStore = new Map();

// Helper functions
const generateOTP = () => {
  return Math.floor(100000 + Math.random() * 900000).toString();
};

const formatPhoneNumber = (phone) => {
  // Remove all non-digit characters
  let cleaned = phone.replace(/\D/g, '');
  
  // Add country code if not present (assuming India +91)
  if (!cleaned.startsWith('91') && cleaned.length === 10) {
    cleaned = '91' + cleaned;
  }
  
  return '+' + cleaned;
};

// Database initialization
const initDatabase = async () => {
  try {
    // Create waitlist table
    await pool.query(`
      CREATE TABLE IF NOT EXISTS waitlist (
        id SERIAL PRIMARY KEY,
        phone_number VARCHAR(20) UNIQUE NOT NULL,
        is_verified BOOLEAN DEFAULT false,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        verified_at TIMESTAMP
      )
    `);

    // Create contact_submissions table
    await pool.query(`
      CREATE TABLE IF NOT EXISTS contact_submissions (
        id SERIAL PRIMARY KEY,
        name VARCHAR(255) NOT NULL,
        email VARCHAR(255) NOT NULL,
        message TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `);


    console.log("Database tables initialized successfully");
  } catch (error) {
    console.error("Database initialization error:", error);
  }
};

// Routes

// Health check
app.get("/", (req, res) => {
  res.json({ message: "Waitlist API is running", status: "healthy" });
});

// Send OTP to WhatsApp
app.post("/api/v1/waitlist/send-otp", otpLimiter, async (req, res) => {
  try {
    const { phoneNumber } = req.body;

    if (!phoneNumber) {
      return res.status(400).json({ error: "Phone number is required" });
    }

    const formattedPhone = formatPhoneNumber(phoneNumber);
    
    if (!validator.isMobilePhone(formattedPhone.substring(1), 'any')) {
      return res.status(400).json({ error: "Invalid phone number format" });
    }

    const otp = generateOTP();
    
    // Store OTP with expiration (10 minutes)
    otpStore.set(formattedPhone, {
      otp,
      expires: Date.now() + 10 * 60 * 1000,
      attempts: 0
    });

    // Send OTP via WhatsApp using Twilio
    await twilioClient.messages.create({
      body: `Your verification code is: ${otp}. This code will expire in 10 minutes.`,
      from: `whatsapp:${process.env.TWILIO_WHATSAPP_NUMBER}`,
      to: `whatsapp:${formattedPhone}`
    });

    res.json({ 
      success: true, 
      message: "OTP sent successfully via WhatsApp",
      phoneNumber: formattedPhone 
    });

  } catch (error) {
    console.error("Send OTP error:", error);
    res.status(500).json({ error: "Failed to send OTP. Please try again." });
  }
});

// Verify OTP and add to waitlist
app.post("/api/v1/waitlist/verify-otp", async (req, res) => {
  try {
    const { phoneNumber, otp } = req.body;

    if (!phoneNumber || !otp) {
      return res.status(400).json({ error: "Phone number and OTP are required" });
    }

    const formattedPhone = formatPhoneNumber(phoneNumber);
    const storedOtpData = otpStore.get(formattedPhone);

    if (!storedOtpData) {
      return res.status(400).json({ error: "OTP not found or expired" });
    }

    if (Date.now() > storedOtpData.expires) {
      otpStore.delete(formattedPhone);
      return res.status(400).json({ error: "OTP has expired" });
    }

    if (storedOtpData.attempts >= 3) {
      otpStore.delete(formattedPhone);
      return res.status(400).json({ error: "Too many invalid attempts" });
    }

    if (storedOtpData.otp !== otp) {
      storedOtpData.attempts++;
      otpStore.set(formattedPhone, storedOtpData);
      return res.status(400).json({ error: "Invalid OTP" });
    }

    // OTP is valid, add to waitlist
    const result = await pool.query(
      `INSERT INTO waitlist (phone_number, is_verified, verified_at) 
       VALUES ($1, true, CURRENT_TIMESTAMP) 
       ON CONFLICT (phone_number) 
       DO UPDATE SET is_verified = true, verified_at = CURRENT_TIMESTAMP
       RETURNING id, phone_number, created_at`,
      [formattedPhone]
    );

    // Clear OTP from store
    otpStore.delete(formattedPhone);

    res.json({
      success: true,
      message: "Successfully added to waitlist",
      data: result.rows[0]
    });

  } catch (error) {
    console.error("Verify OTP error:", error);
    res.status(500).json({ error: "Failed to verify OTP. Please try again." });
  }
});

// Contact form submission
app.post("/api/v1/contact", async (req, res) => {
  try {
    const { name, email, message } = req.body;

    if (!name || !email || !message) {
      return res.status(400).json({ error: "Name, email, and message are required" });
    }

    if (!validator.isEmail(email)) {
      return res.status(400).json({ error: "Invalid email format" });
    }

    if (name.length < 2 || name.length > 255) {
      return res.status(400).json({ error: "Name must be between 2 and 255 characters" });
    }

    if (message.length < 10 || message.length > 2000) {
      return res.status(400).json({ error: "Message must be between 10 and 2000 characters" });
    }

    const result = await pool.query(
      `INSERT INTO contact_submissions (name, email, message) 
       VALUES ($1, $2, $3) 
       RETURNING id, name, email, created_at`,
      [name.trim(), email.trim(), message.trim()]
    );

    res.json({
      success: true,
      message: "Contact form submitted successfully",
      data: result.rows[0]
    });

  } catch (error) {
    console.error("Contact form error:", error);
    res.status(500).json({ error: "Failed to submit contact form. Please try again." });
  }
});

// Newsletter subscription


// Get waitlist statistics (optional admin endpoint)
app.get("/api/v1/admin/stats", async (req, res) => {
  try {
    const waitlistCount = await pool.query("SELECT COUNT(*) FROM waitlist WHERE is_verified = true");
    const contactCount = await pool.query("SELECT COUNT(*) FROM contact_submissions");

    res.json({
      success: true,
      data: {
        waitlistCount: parseInt(waitlistCount.rows[0].count),
        contactSubmissions: parseInt(contactCount.rows[0].count),
      }
    });

  } catch (error) {
    console.error("Stats error:", error);
    res.status(500).json({ error: "Failed to fetch statistics" });
  }
});

// Error handling middleware
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ error: "Something went wrong!" });
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({ error: "Endpoint not found" });
});

// Initialize database and start server
const PORT = process.env.PORT || 3000;

initDatabase().then(() => {
  app.listen(PORT, () => {
    console.log(`Server is running on port ${PORT}`);
    console.log(`Health check available at: http://localhost:${PORT}/`);
  });
});

// Graceful shutdown
process.on('SIGINT', async () => {
  console.log('Shutting down gracefully...');
  await pool.end();
  process.exit(0);
});

export default app;