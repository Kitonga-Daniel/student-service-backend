require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const mongoSanitize = require('express-mongo-sanitize');
const xss = require('xss-clean');

const app = express();

// Middleware
app.use(cors());              // Add this before your routes
app.use(express.json({ limit: '50mb' })); // Limit bumped to 50mb to guarantee safety
app.use(express.urlencoded({ limit: '50mb', extended: true }));
app.use(cookieParser()); // Parse cookies

// Prevent NoSQL Injection (Manually applied to safely avoid req.query crashes)
app.use((req, res, next) => {
    if (req.body) req.body = mongoSanitize.sanitize(req.body);
    if (req.params) req.params = mongoSanitize.sanitize(req.params);
    next();
});

// Prevent XSS Attacks (Manually applied to safely avoid req.query crashes)
app.use((req, res, next) => {
    const cleanTarget = { body: req.body, query: {}, params: req.params };
    xss()(cleanTarget, res, () => {
        req.body = cleanTarget.body;
        req.params = cleanTarget.params;
        next();
    });
});
app.use(express.static('public')); // Serves your HTML files

// Connect to MongoDB
const databaseUrl = process.env.DATABASE_URL;
if (!databaseUrl) {
    console.error('❌ DATABASE_URL is not defined in the environment variables!');
    process.exit(1);
}
mongoose.connect(databaseUrl)
    .then(() => console.log('✅ Connected to MongoDB'))
    .catch(err => console.error('❌ MongoDB Connection Error:', err));

// Define the Request Model
const requestSchema = new mongoose.Schema({
    title: String,
    description: String,
    category: { type: String, default: 'General' },
    studentName: String, // For easy display on admin dashboard
    studentId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    status: { type: String, default: 'Pending' },
    assignedStaffId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    studentVerification: { type: String, enum: ['unconfirmed', 'resolved', 'not_resolved'], default: 'unconfirmed' }
}, { timestamps: true });
const Request = mongoose.model('Request', requestSchema);

// Define the User Model (Admin)
const userSchema = new mongoose.Schema({
    username: { type: String, required: true, unique: true },
    password: { type: String, required: true },
    role: { type: String, enum: ['student', 'staff', 'admin'], default: 'student' },
    profileImage: { type: String, default: '' }, // Stores the image as a Base64 string
    fullName: { type: String },
    phoneNumber: String,
    email: { type: String, unique: true, sparse: true },
    cvUrl: String,
    specialization: String
});

const User = mongoose.model('User', userSchema);

// Define the Feedback Model
const feedbackSchema = new mongoose.Schema({
    firstName: String,
    lastName: String,
    email: String,
    phoneNumber: String,
    message: String,
    status: { type: String, default: 'Unread' }
}, { timestamps: true });
const Feedback = mongoose.model('Feedback', feedbackSchema);

// Auth Middleware to protect routes
const authenticateToken = (req, res, next) => {
    const token = req.cookies.token; // Read securely from HTTP-only cookie

    if (!token) return res.status(401).json({ error: 'Access denied. No token provided.' });

    jwt.verify(token, process.env.JWT_SECRET || 'supersecretkey', (err, user) => {
        if (err) return res.status(403).json({ error: 'Invalid or expired token.' });
        req.user = user;
        next();
    });
};

// POST Route: Register a user
app.post('/api/auth/register', async (req, res) => {
    console.log('Registering User:', req.body);
    try {
        let { username, password, role, fullName, phoneNumber, email, cvUrl, specialization } = req.body;
               // Ensure Staff use their full name as their login username
        if (role === 'staff' && fullName) {
            username = fullName;
        }
        
        const existingUser = await User.findOne({ username });
        if (existingUser) {
            return res.status(400).json({ error: 'Username already taken' });
        }
        const hashedPassword = await bcrypt.hash(password, 10);
        const newUser = new User({ username, password: hashedPassword, role, fullName, phoneNumber, email, cvUrl, specialization });
        await newUser.save();
        console.log('New User Registered:', newUser);
        res.status(201).json({ message: 'User registered successfully' });
    } catch (error) {
        console.log(error);
        res.status(500).json({ error: 'Registration failed' });
    }
});

// POST Route: User Login
app.post('/api/auth/login', async (req, res) => {
    try {
        const { username, password, role } = req.body;
        const user = await User.findOne({ username });
        
        if (!user) return res.status(400).json({ error: 'Invalid credentials' });
        
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(400).json({ error: 'Invalid credentials' });

        // Enforce that the user is logging into their designated portal
        if (role && user.role !== role) {
            return res.status(403).json({ error: `Access denied. You do not have ${role} privileges.` });
        }

        // Generate JWT valid for 2 hours
        const token = jwt.sign({ id: user._id, role: user.role, username: user.username }, process.env.JWT_SECRET || 'supersecretkey', { expiresIn: '2h' });
        
        // Securely set the token in an HTTP-only cookie
        res.cookie('token', token, {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production', // Use HTTPS in production
            sameSite: 'strict',
            maxAge: 2 * 60 * 60 * 1000 // 2 hours
        });
        res.status(200).json({ role: user.role });
    } catch (error) {
        res.status(500).json({ error: 'Login failed' });
    }
});

// POST Route: Logout
app.post('/api/auth/logout', (req, res) => {
    res.clearCookie('token');
    res.status(200).json({ message: 'Logged out successfully' });
});

// GET Route: Fetch User Profile
app.get('/api/users/profile', authenticateToken, async (req, res) => {
    try {
        const user = await User.findById(req.user.id).select('-password');
        if (!user) return res.status(404).json({ error: 'User not found' });
        res.status(200).json(user);
    } catch (error) {
        res.status(500).json({ error: 'Failed to fetch profile' });
    }
});

// PUT Route: Update User Profile
app.put('/api/users/profile', authenticateToken, async (req, res) => {
    try {
        const { username, password, profileImage, specialization } = req.body;
        const user = await User.findById(req.user.id);
        if (!user) return res.status(404).json({ error: 'User not found' });

        if (username && username !== user.username) {
            const existing = await User.findOne({ username });
            if (existing) return res.status(400).json({ error: 'Username already taken' });
            user.username = username;
        }
        if (password) {
            user.password = await bcrypt.hash(password, 10);
        }
        if (profileImage !== undefined) {
            user.profileImage = profileImage;
        }
        if (specialization !== undefined) {
            user.specialization = specialization;
        }
        await user.save();

        // Generate new token because username might have changed
        const token = jwt.sign({ id: user._id, role: user.role, username: user.username }, process.env.JWT_SECRET || 'supersecretkey', { expiresIn: '2h' });
        
        res.cookie('token', token, {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'strict',
            maxAge: 2 * 60 * 60 * 1000
        });
        res.status(200).json({ message: 'Profile updated successfully' });
    } catch (error) {
        res.status(500).json({ error: 'Failed to update profile' });
    }
});

// GET Route: Fetch all staff members
app.get('/api/users/staff', authenticateToken, async (req, res) => {
    try {
        const staff = await User.find({ role: 'staff' }).select('-password');
        res.status(200).json(staff);
    } catch (error) {
        res.status(500).json({ error: 'Failed to fetch staff members' });
    }
});

// POST Route: Create a new service request
app.post('/api/requests', authenticateToken, async (req, res) => {
    try {
        const { title, description, category } = req.body;
        const newRequest = new Request({ 
            title, 
            description, 
            category: category || 'General',
            studentName: req.user.username, // Get username from JWT
            studentId: req.user.id          // Get user ID from JWT
        });
        await newRequest.save();
        res.status(201).json(newRequest);
    } catch (error) {
        res.status(500).json({ error: 'Failed to create request' });
    }
});

// GET Route: Fetch all service requests
app.get('/api/requests', authenticateToken, async (req, res) => {
    try {
        let requests;
        // Filter based on user role and populate assigned staff details
        if (req.user.role === 'admin') {
            requests = await Request.find().populate('assignedStaffId', 'username fullName phoneNumber email cvUrl specialization').sort({ createdAt: -1 });
        } else if (req.user.role === 'staff') {
            requests = await Request.find({ assignedStaffId: req.user.id }).populate('assignedStaffId', 'username fullName phoneNumber email cvUrl specialization').sort({ createdAt: -1 });
        } else {
            requests = await Request.find({ studentId: req.user.id }).populate('assignedStaffId', 'username fullName phoneNumber email cvUrl specialization').sort({ createdAt: -1 });
        }
        res.status(200).json(requests);
    } catch (error) {
        res.status(500).json({ error: 'Failed to fetch requests' });
    }
});

// GET Route: Fetch staff specific tasks
app.get('/api/staff/tasks', authenticateToken, async (req, res) => {
    try {
        const tasks = await Request.find({ assignedStaffId: req.user.id }).populate('assignedStaffId', 'username fullName phoneNumber email cvUrl specialization').sort({ createdAt: -1 });
        res.status(200).json(tasks);
    } catch (error) {
        res.status(500).json({ error: 'Failed to fetch staff tasks' });
    }
});

// PATCH Route: Assign staff to request
app.patch('/api/requests/:id/assign', authenticateToken, async (req, res) => {
    try {
        const { staffId, reason } = req.body;
        const updatedRequest = await Request.findByIdAndUpdate(
            req.params.id,
            { assignedStaffId: staffId, status: 'In Progress' }, // Assigning auto-sets status
            { returnDocument: 'after' } 
        ).populate('assignedStaffId', 'username fullName');
        
        if (!updatedRequest) {
            return res.status(404).json({ error: 'Request not found' });
        }
        
        // Log reassignment actions for admin tracking
        if (reason) {
            console.log(`[LOG] Task ${req.params.id} RE-ASSIGNED to ${updatedRequest.assignedStaffId.fullName || updatedRequest.assignedStaffId.username}. Reason: ${reason}`);
        } else {
            console.log(`[LOG] Task ${req.params.id} ASSIGNED to ${updatedRequest.assignedStaffId.fullName || updatedRequest.assignedStaffId.username}`);
        }
        
        res.status(200).json(updatedRequest);
    } catch (error) {
        res.status(500).json({ error: 'Failed to assign/re-assign staff' });
    }
});

// PATCH Route: Update request status (Protected)
app.patch('/api/requests/:id', authenticateToken, async (req, res) => {
    try {
        const { status, studentVerification } = req.body;
        const updateData = {};
        
        if (status) {
            updateData.status = status;
            // If staff marks it completed, reset the verification so student can verify again
            if (status === 'Completed') {
                updateData.studentVerification = 'unconfirmed';
            }
        }
        if (studentVerification) updateData.studentVerification = studentVerification;

        const updatedRequest = await Request.findByIdAndUpdate(
            req.params.id,
            updateData,
            { returnDocument: 'after' } // Returns the updated document
        );
        
        if (!updatedRequest) {
            return res.status(404).json({ error: 'Request not found' });
        }
        res.status(200).json(updatedRequest);
    } catch (error) {
        res.status(500).json({ error: 'Failed to update status' });
    }
});

// DELETE Route: Delete a request (Protected)
app.delete('/api/requests/:id', authenticateToken, async (req, res) => {
    try {
        const deletedRequest = await Request.findByIdAndDelete(req.params.id);
        if (!deletedRequest) {
            return res.status(404).json({ error: 'Request not found' });
        }
        res.status(200).json({ message: 'Request deleted successfully' });
    } catch (error) {
        res.status(500).json({ error: 'Failed to delete request' });
    }
});

// POST Route: Submit Feedback
app.post('/api/feedback', async (req, res) => {
    try {
        const { firstName, lastName, email, phoneNumber, message } = req.body;
        const newFeedback = new Feedback({ firstName, lastName, email, phoneNumber, message });
        await newFeedback.save();
        res.status(201).json({ message: 'Feedback submitted successfully' });
    } catch (error) {
        res.status(500).json({ error: 'Failed to submit feedback' });
    }
});

// GET Route: Fetch Feedbacks (Admin)
app.get('/api/feedback', authenticateToken, async (req, res) => {
    try {
        if (req.user.role !== 'admin') {
            return res.status(403).json({ error: 'Access denied' });
        }
        const feedbacks = await Feedback.find().sort({ createdAt: -1 });
        res.status(200).json(feedbacks);
    } catch (error) {
        res.status(500).json({ error: 'Failed to fetch feedback' });
    }
});

// Basic Route for testing
app.get('/', (req, res) => {
    res.send('Server is running');
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
    console.log(`🚀 Server spinning on http://localhost:${PORT}`);
});