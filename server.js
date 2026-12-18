
require('dotenv').config();

const express = require('express');
const app = express();
const port = process.env.SERVER_PORT || 9000;

const fs = require('fs');
const path = require('path');
const dns = require('dns');
const cors = require('cors');
const multer = require('multer');
const cookieParser = require('cookie-parser');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const axios = require('axios');
const nodemailer = require('nodemailer');

dns.setServers(['8.8.8.8', '1.1.1.1']);

// GENERAL MIDDLEWARE

app.use(cors({
    origin: 'https://projfrontend-q3mq.onrender.com',
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// UPLOAD FOLDER

const uploadDir = path.join(__dirname, 'public', 'uploads');

if (!fs.existsSync(uploadDir)) {
    fs.mkdirSync(uploadDir, { recursive: true });
}

app.use('/uploads', express.static(uploadDir));

// DATABASE CONNECTION

const mongoURI = process.env.MONGO_URI;

mongoose.connect(mongoURI)
    .then(() => console.log('MongoDB connected successfully'))
    .catch((err) => console.log('MongoDB connection error:', err));

// EMAIL CONFIGURATION

const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: {
        user: process.env.SMTP_UNAME,
        pass: process.env.SMTP_PASS
    }
});

const saltRounds = 10;

// MULTER CONFIGURATION

const storage = multer.diskStorage({
    destination: function (req, file, cb) {
        cb(null, uploadDir);
    },

    filename: function (req, file, cb) {
        const filename =
            Date.now() +
            Math.round(Math.random() * 1E9) +
            file.originalname;

        cb(null, filename);
    }
});

const upload = multer({ storage });

// MONGOOSE MODELS

// REGISTER MODEL

const RegisterSchema = new mongoose.Schema({
    name: {
        type: String,
        required: [true, 'Name is required'],
        trim: true,
        minlength: [3, 'Name must be at least 3 characters'],
        maxlength: [50, 'Name cannot exceed 50 characters'],
        match: [/^[A-Za-z\s]+$/, 'Name can contain only letters and spaces']
    },

    phone: {
        type: String,
        required: [true, 'Phone number is required'],
        match: [/^[0-9]{10}$/, 'Phone number must be exactly 10 digits']
    },

    username: {
        type: String,
        required: true,
        unique: true,
        trim: true,
        lowercase: true,
        minlength: [4, 'Username must be at least 4 characters']
    },

    pass: {
        type: String,
        required: true,
        minlength: [6, 'Password must be at least 6 characters'],
        match: [
            /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&]).+$/,
            'Password must include uppercase, lowercase, number and special character'
        ]
    },

    usertype: {
        type: String,
        enum: ['admin', 'user'],
        default: 'user'
    },

    isActivated: {
        type: Boolean,
        default: false
    },

    acttoken: String

}, { versionKey: false });

const RegisterModel = mongoose.model(
    'register',
    RegisterSchema,
    'register'
);

// RESET PASSWORD MODEL

const resetPassSchema = new mongoose.Schema({
    username: String,
    token: String,
    linkexpire: Date
}, { versionKey: false });

const resetPassModel = mongoose.model(
    'resetpass',
    resetPassSchema,
    'resetpass'
);

// CATEGORY MODEL

const CategorySchema = new mongoose.Schema({
    catname: String,
    picname: String
}, { versionKey: false });

const CategoryModel = mongoose.model(
    'category',
    CategorySchema,
    'category'
);

// SUBCATEGORY MODEL

const SubCategorySchema = new mongoose.Schema({
    catid: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'category'
    },
    subcatname: String,
    picname: String
}, { versionKey: false });

const SubCategoryModel = mongoose.model(
    'subcategory',
    SubCategorySchema,
    'subcategory'
);

// PRODUCT MODEL

const ProductSchema = new mongoose.Schema({
    catid: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'category'
    },
    subcatid: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'subcategory'
    },
    prodname: String,
    rate: Number,
    discount: Number,
    description: String,
    stock: Number,
    featured: String,
    picname: String
}, { versionKey: false });

const ProductModel = mongoose.model(
    'product',
    ProductSchema,
    'product'
);

// CART MODEL

const CartSchema = new mongoose.Schema({
    prodid: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'product'
    },
    picname: String,
    prodname: String,
    rate: Number,
    qty: Number,
    tcost: Number,
    username: String
}, { versionKey: false });

const CartModel = mongoose.model(
    'cart',
    CartSchema,
    'cart'
);

// ORDER MODEL

const OrderSchema = new mongoose.Schema({
    uname: String,
    billamt: Number,
    pmode: String,
    cardinfo: Object,
    address: String,
    orderdate: Date,
    status: String,
    orderitems: [Object]
}, { versionKey: false });

const OrderModel = mongoose.model(
    'order',
    OrderSchema,
    'order'
);

// CONTACT MODEL

const ContactSchema = new mongoose.Schema({
    name: String,
    email: String,
    phone: String,
    message: String,
    createdAt: {
        type: Date,
        default: Date.now
    }
});

const Contact = mongoose.model('Contact', ContactSchema);
// MIDDLEWARE
// VERIFY ACCESS TOKEN

async function verifytoken(req, res, next) {
    try {
        const token = req.cookies?.authToken;

        if (!token) {
            return res.status(401).json({
                success: 0,
                msg: 'Access token missing'
            });
        }

        const decoded = jwt.verify(
            token,
            process.env.JSECRETKEY
        );

        const user = await RegisterModel.findById(decoded.id)
            .select('_id username usertype');

        if (!user) {
            return res.status(401).json({
                success: 0,
                msg: 'User not found'
            });
        }

        req.user = {
            id: user._id,
            uname: user.username,
            role: user.usertype
        };

        next();

    } catch (error) {
        console.log('Token verification error:', error.message);

        return res.status(401).json({
            success: 0,
            msg: 'Invalid or expired token'
        });
    }
}

// VERIFY ADMIN

function verifyAdmin(req, res, next) {
    console.log('checking admin');

    if (!req.user || req.user.role !== 'admin') {
        return res.status(403).json({
            message: 'Access Denied: Admins only'
        });
    }

    next();
}

// VERIFY CAPTCHA

const verifyCaptcha = async (req, res, next) => {
    try {
        const gtoken = req.body.gtoken;

        if (!gtoken) {
            return res.send({ success: -2 });
        }

        if (!process.env.RECAPTCHA_SECRET_KEY) {
            console.log('RECAPTCHA_SECRET_KEY is missing');
            return res.send({ success: -4 });
        }

        const response = await fetch(
            'https://www.google.com/recaptcha/api/siteverify',
            {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/x-www-form-urlencoded'
                },
                body: new URLSearchParams({
                    secret: process.env.RECAPTCHA_SECRET_KEY,
                    response: gtoken
                })
            }
        );

        const data = await response.json();

        if (!data.success) {
            return res.send({ success: -4 });
        }

        next();

    } catch (error) {
        console.log(error);
        return res.send({ success: -4 });
    }
};
// ============================================================
// AUTHENTICATION APIs
// ============================================================


// REGISTER

app.post('/api/register', async (req, res) => {
    try {
        const findresult = await RegisterModel.findOne({
            username: req.body.uname
        });

        if (findresult) {
            return res.send({
                success: -2,
                msg: 'Username already exists'
            });
        }

        const token = crypto.randomBytes(20).toString('hex');

        const hashedtoken = crypto
            .createHash('sha256')
            .update(token)
            .digest('hex');

        const activationLink =
            `${process.env.FRONTEND_URL}/activateaccount?acttoken=${token}`;

        const hash = await bcrypt.hash(
            req.body.pass,
            saltRounds
        );

        const newrecord = new RegisterModel({
            name: req.body.pname || req.body.name,
            phone: req.body.phone,
            username: req.body.uname,
            pass: hash,
            isActivated: false,
            acttoken: hashedtoken
        });

        const result = await newrecord.save();

        if (result) {
            const mailOptions = {
                from: process.env.SMTP_UNAME,
                to: req.body.uname,
                subject: 'Activation mail from ShoppingWorld.com',

                html: `
                    Dear ${req.body.pname || req.body.name || 'User'},<br/><br/>

                    Thanks for signing up on our website.<br/><br/>

                    Click on the following link to activate your account:<br/><br/>

                    <a href="${activationLink}">
                        Activate your account
                    </a>

                    <br/><br/>
                    If the above link does not work, copy and paste this URL:<br/>
                    ${activationLink}

                    <br/><br/>
                    Thanks,<br/>
                    Team ShoppingWorld.com
                `
            };

            try {
                const info = await transporter.sendMail(mailOptions);

                console.log('Email sent:', info.messageId);

                return res.send({ success: 1 });

            } catch (error) {
                console.log('Email error:', error);

                return res.send({ success: -1 });
            }
        }

        return res.send({
            success: 0,
            msg: 'Problem while signing up, try again'
        });

    } catch (e) {
        console.log(e.message);

        if (e.code === 11000) {
            return res.send({
                success: -2,
                msg: 'Username already exists'
            });
        }

        return res.send({
            success: 0,
            msg: e.message
        });
    }
});


// ACTIVATE ACCOUNT

app.get('/api/activateaccount', async (req, res) => {
    try {
        const token = req.query.acttoken;

        if (!token) {
            return res.send({
                success: 0,
                msg: 'Activation token is missing'
            });
        }

        const hashedToken = crypto
            .createHash('sha256')
            .update(token)
            .digest('hex');

        const result = await RegisterModel.updateOne(
            {
                acttoken: hashedToken,
                isActivated: false
            },
            {
                $set: { isActivated: true },
                $unset: { acttoken: '' }
            }
        );

        if (result.modifiedCount === 1) {
            return res.send({
                success: 1,
                msg: 'Account activated successfully'
            });
        }

        return res.send({
            success: 0,
            msg: 'Invalid token or account already activated'
        });

    } catch (e) {
        console.log('ACTIVATION ERROR:', e.message);

        return res.status(500).send({
            success: 0,
            msg: 'Activation failed'
        });
    }
});


// RESEND ACTIVATION EMAIL

app.get('/api/resendactmail', async (req, res) => {
    try {
        const username = req.query.uname;

        if (!username) {
            return res.send({
                success: 0,
                message: 'Username/email is required'
            });
        }

        const result = await RegisterModel.findOne({
            username: username
        });

        if (!result) {
            return res.send({
                success: 0,
                message: 'User not found'
            });
        }

        if (result.isActivated === true) {
            return res.send({
                success: 0,
                message: 'Account is already activated'
            });
        }

        const token = crypto.randomBytes(32).toString('hex');

        const hashedToken = crypto
            .createHash('sha256')
            .update(token)
            .digest('hex');

        const result2 = await RegisterModel.updateOne(
            { username: username },
            { $set: { acttoken: hashedToken } }
        );

        if (result2.matchedCount !== 1) {
            return res.send({
                success: 0,
                message: 'Activation token could not be updated'
            });
        }

        const activationLink =
            `${process.env.FRONTEND_URL}/activateaccount?acttoken=${token}`;

        const mailOptions = {
            from: process.env.SMTP_UNAME,
            to: username,
            subject: 'Activate your account : Groshop.com',

            html: `
                Dear ${result.name || 'User'}<br/><br/>

                Thanks for signing up on our website.<br/><br/>

                Please click on the following link to activate your account:<br/><br/>

                <a href="${activationLink}">
                    Activate your account
                </a>

                <br/><br/>

                If the above link does not work, copy and paste this URL:<br/>
                ${activationLink}

                <br/><br/>
                Thanks,<br/>
                Team GroShop.com
            `
        };

        try {
            const info = await transporter.sendMail(mailOptions);

            console.log('Email sent:', info.messageId);

            return res.send({
                success: 1,
                message: 'Activation email sent successfully'
            });

        } catch (error) {
            console.log('Email sending failed:', error);

            return res.send({
                success: 0,
                message: 'Email sending failed'
            });
        }

    } catch (e) {
        console.log('Resend activation error:', e);

        return res.send({
            success: 0,
            message: 'Server error'
        });
    }
});


// CREATE ADMIN

app.post(
    '/api/createadmin',
    verifytoken,
    verifyAdmin,
    async (req, res) => {
        try {
            const existingUser = await RegisterModel.findOne({
                username: req.body.uname
            });

            if (existingUser) {
                return res.send({
                    success: -2,
                    msg: 'Username already exists'
                });
            }

            const hash = await bcrypt.hash(
                req.body.pass,
                saltRounds
            );

            const newrecord = new RegisterModel({
                name: req.body.pname || req.body.name,
                phone: req.body.phone,
                username: req.body.uname,
                pass: hash,
                usertype: 'admin',
                isActivated: true
            });

            const result = await newrecord.save();

            if (result) {
                return res.send({ success: 1 });
            }

            return res.send({
                success: 0,
                msg: 'Problem while creating admin, try again'
            });

        } catch (e) {
            console.log(e);

            return res.send({
                success: 0,
                msg: e.message
            });
        }
    }
);


// LOGIN

app.post('/api/login', async (req, res) => {
    try {
        console.log('LOGIN REQUEST:', req.body);

        const result = await RegisterModel.findOne({
            username: req.body.uname
        });

        if (!result) {
            return res.send({
                success: -2,
                msg: 'Invalid username or password'
            });
        }

        const passwordMatch = await bcrypt.compare(
            req.body.pass,
            result.pass
        );

        if (!passwordMatch) {
            return res.send({
                success: 0,
                msg: 'Invalid username or password'
            });
        }

        if (result.isActivated !== true) {
            return res.send({
                success: -3,
                msg: 'User is not activated'
            });
        }

        const accessToken = jwt.sign(
            {
                id: result._id,
                role: result.usertype
            },
            process.env.JSECRETKEY,
            {
                expiresIn: '15m'
            }
        );

        const refreshToken = jwt.sign(
            {
                id: result._id
            },
            process.env.REFRESH_SECRET_KEY,
            {
                expiresIn: '7d'
            }
        );

        const result2 = {
            _id: result._id,
            name: result.name,
            username: result.username,
            usertype: result.usertype
        };

        res.cookie('authToken', accessToken, {
            httpOnly: true,
            secure: false,
            sameSite: 'lax',
            maxAge: 15 * 60 * 1000,
            path: '/'
        });

        res.cookie('refreshToken', refreshToken, {
            httpOnly: true,
            secure: false,
            sameSite: 'lax',
            maxAge: 7 * 24 * 60 * 60 * 1000,
            path: '/api'
        });

        console.log('LOGIN SUCCESS');

        return res.send({
            success: 1,
            userdata: result2
        });

    } catch (e) {
        console.log('LOGIN ERROR:', e);

        return res.status(500).send({
            success: 0,
            msg: 'Server error'
        });
    }
});


// LOGOUT

app.post('/api/logout', (req, res) => {
    try {
        res.clearCookie('authToken', {
            httpOnly: true,
            secure: false,
            sameSite: 'lax',
            path: '/'
        });

        res.clearCookie('refreshToken', {
            httpOnly: true,
            secure: false,
            sameSite: 'lax',
            path: '/api'
        });

        return res.status(200).json({
            success: 1,
            msg: 'Logout successful'
        });

    } catch (e) {
        console.log('Logout error:', e);

        return res.status(500).json({
            success: 0,
            msg: 'Server error'
        });
    }
});


// REFRESH TOKEN

app.post('/api/refresh-token', async (req, res) => {
    try {
        console.log('REFRESH API CALLED');

        const refreshToken = req.cookies?.refreshToken;

        if (!refreshToken) {
            return res.status(200).json({
                success: 0,
                authenticated: false,
                msg: 'Refresh token missing'
            });
        }

        const decoded = jwt.verify(
            refreshToken,
            process.env.REFRESH_SECRET_KEY
        );

        const result = await RegisterModel.findById(decoded.id);

        if (!result) {
            return res.status(200).json({
                success: 0,
                authenticated: false,
                msg: 'User not found'
            });
        }

        if (result.isActivated !== true) {
            return res.status(401).json({
                success: 0,
                authenticated: false,
                msg: 'User is not activated'
            });
        }

        const newAccessToken = jwt.sign(
            {
                id: result._id,
                role: result.usertype
            },
            process.env.JSECRETKEY,
            {
                expiresIn: '15m'
            }
        );

        res.cookie('authToken', newAccessToken, {
            httpOnly: true,
            secure: false,
            sameSite: 'lax',
            maxAge: 15 * 60 * 1000,
            path: '/'
        });

        const result2 = {
            _id: result._id,
            name: result.name,
            username: result.username,
            usertype: result.usertype
        };

        return res.json({
            success: 1,
            userdata: result2
        });

    } catch (error) {
        console.log('REFRESH ERROR:', error.message);

        return res.status(401).json({
            success: 0,
            authenticated: false,
            msg: 'Invalid or expired refresh token'
        });
    }
});


// FORGOT PASSWORD

app.get('/api/forgotpassword', async (req, res) => {
    try {
        const uname = req.query.uname;

        console.log('Forgot Password Request:', uname);

        if (!uname) {
            return res.send({
                success: 0,
                message: 'Username/email is required'
            });
        }

        const result = await RegisterModel.findOne({
            username: uname
        });

        if (!result) {
            return res.send({
                success: 0,
                message: 'Invalid username/email'
            });
        }

        const exptime = new Date(
            Date.now() + 15 * 60 * 1000
        );

        const token = crypto.randomBytes(32).toString('hex');

        const hashedToken = crypto
            .createHash('sha256')
            .update(token)
            .digest('hex');

        await resetPassModel.deleteMany({
            username: uname
        });

        const newrecord = new resetPassModel({
            username: uname,
            token: hashedToken,
            linkexpire: exptime
        });

        await newrecord.save();

        const mailOptions = {
            from: process.env.SMTP_UNAME,
            to: uname,
            subject: 'Reset your account password :: Groshop.com',

            html: `
                <h3>Hello!</h3>

                <p>Please click on the following link to reset your password.</p>

                <p>
                    <a href="${process.env.FRONTEND_URL}/resetpassword?token=${token}">
                        Reset Password
                    </a>
                </p>

                <p>This link will expire in 15 minutes.</p>

                <br>
                <p>Regards,<br>Team Groshop.com</p>
            `
        };

        const info = await transporter.sendMail(mailOptions);

        console.log('Email sent successfully:', info.messageId);

        return res.send({
            success: 1,
            message: 'Password reset link sent to your email.'
        });

    } catch (error) {
        console.error('FORGOT PASSWORD ERROR:', error);

        return res.send({
            success: -1,
            message: error.message
        });
    }
});


// VALIDATE RESET TOKEN

app.post('/api/validatetoken', async (req, res) => {
    try {
        const { token } = req.body;

        if (!token) {
            return res.send({
                success: 0,
                message: 'Token is required'
            });
        }

        const hashedToken = crypto
            .createHash('sha256')
            .update(token)
            .digest('hex');

        const result = await resetPassModel.findOne({
            token: hashedToken
        });

        if (!result) {
            return res.send({
                success: 0,
                message: 'Invalid token'
            });
        }

        if (result.linkexpire < Date.now()) {
            return res.send({
                success: 0,
                message: 'Token has expired'
            });
        }

        return res.send({
            success: 1,
            message: 'Valid token'
        });

    } catch (error) {
        console.log('VALIDATE TOKEN ERROR:', error);

        return res.send({
            success: 0,
            message: error.message
        });
    }
});


// RESET PASSWORD

app.put('/api/resetpassword', async (req, res) => {
    try {
        if (!req.body.token || !req.body.newpass) {
            return res.status(400).send({
                success: 0,
                message: 'Token and new password are required'
            });
        }

        if (req.body.newpass.length < 6) {
            return res.status(400).send({
                success: 0,
                message: 'Password must be at least 6 characters'
            });
        }

        const hashedToken = crypto
            .createHash('sha256')
            .update(req.body.token)
            .digest('hex');

        const result = await resetPassModel.findOne({
            token: hashedToken
        });

        if (!result) {
            return res.send({
                success: 0,
                message: 'Invalid token'
            });
        }

        if (result.linkexpire < Date.now()) {
            return res.send({
                success: 0,
                message: 'Token has expired'
            });
        }

        const hash = await bcrypt.hash(
            req.body.newpass,
            saltRounds
        );

        const updateresult = await RegisterModel.updateOne(
            { username: result.username },
            { $set: { pass: hash } }
        );

        if (updateresult.modifiedCount === 1) {
            await resetPassModel.deleteOne({
                _id: result._id
            });

            return res.send({
                success: 1,
                message: 'Password reset successfully'
            });
        }

        return res.send({
            success: 0,
            message: 'Password could not be updated'
        });

    } catch (e) {
        console.log(e);

        return res.send({
            success: 0,
            message: e.message
        });
    }
});
// ============================================================
// MEMBER APIs
// ============================================================


// GET USER BY EMAIL

app.get('/api/getuserbyemail/:un', async (req, res) => {
    try {
        const result = await RegisterModel.findOne({
            username: req.params.un
        }).select('-pass');

        if (!result) {
            return res.json({ success: 0 });
        }

        return res.json({
            success: 1,
            udata: result
        });

    } catch (e) {
        console.log(e);
        return res.json({ success: 0 });
    }
});


// GET ALL MEMBERS

app.get('/api/getallmembers', verifytoken, verifyAdmin, async (req, res) => {
    try {
        const result = await RegisterModel.find().select('-pass');

        if (result.length === 0) {
            return res.json({ success: 0 });
        }

        return res.json({
            success: 1,
            udata: result
        });

    } catch (e) {
        console.log(e);
        return res.json({ success: 0 });
    }
});


// DELETE MEMBER

app.delete('/api/delmember', verifytoken, verifyAdmin, async (req, res) => {
    try {
        const result = await RegisterModel.deleteOne({
            _id: req.query.mid
        });

        if (result.deletedCount === 1) {
            return res.json({ success: 1 });
        }

        return res.json({ success: 0 });

    } catch (e) {
        console.log(e);
        return res.json({ success: 0 });
    }
});


// CHANGE PASSWORD

app.put('/api/changepassword', verifytoken, async (req, res) => {
    try {
        const user = await RegisterModel.findOne({
            username: req.body.uname
        });

        if (!user) {
            return res.json({ success: 0 });
        }

        const passwordMatch = await bcrypt.compare(
            req.body.currpass,
            user.pass
        );

        if (!passwordMatch) {
            return res.json({ success: -1 });
        }

        const hashedPassword = await bcrypt.hash(
            req.body.newpass,
            saltRounds
        );

        const result = await RegisterModel.updateOne(
            { username: req.body.uname },
            { $set: { pass: hashedPassword } }
        );

        if (result.modifiedCount === 1) {
            return res.json({ success: 1 });
        }

        return res.json({ success: 0 });

    } catch (e) {
        console.log(e);
        return res.json({ success: 0 });
    }
});


// ============================================================
// CATEGORY APIs
// ============================================================


// ADD CATEGORY

app.post(
    '/api/addcategory',
    verifytoken,
    verifyAdmin,
    upload.single('pic'),
    async (req, res) => {
        try {
            const imagename = req.file
                ? req.file.filename
                : 'defaultpic.jpg';

            const newCategory = new CategoryModel({
                catname: req.body.catname,
                picname: imagename
            });

            await newCategory.save();

            return res.json({ success: 1 });

        } catch (e) {
            console.log(e);
            return res.json({ success: 0 });
        }
    }
);


// UPDATE CATEGORY

app.put(
    '/api/updatecategory',
    verifytoken,
    verifyAdmin,
    upload.single('pic'),
    async (req, res) => {
        try {
            let imagename;

            if (req.file) {
                imagename = req.file.filename;

                if (
                    req.body.oldpicname &&
                    req.body.oldpicname !== 'defaultpic.jpg'
                ) {
                    const oldImagePath = path.join(
                        uploadDir,
                        path.basename(req.body.oldpicname)
                    );

                    if (fs.existsSync(oldImagePath)) {
                        fs.unlinkSync(oldImagePath);
                    }
                }

            } else {
                imagename = req.body.oldpicname;
            }

            const result = await CategoryModel.updateOne(
                { _id: req.body.cid },
                {
                    catname: req.body.catname,
                    picname: imagename
                }
            );

            if (result.modifiedCount === 1) {
                return res.json({ success: 1 });
            }

            return res.json({ success: 0 });

        } catch (e) {
            console.log(e);
            return res.json({ success: 0 });
        }
    }
);


// GET ALL CATEGORIES

app.get('/api/getallcat', async (req, res) => {
    try {
        const result = await CategoryModel.find();

        if (result.length === 0) {
            return res.json({ success: 0 });
        }

        return res.json({
            success: 1,
            cdata: result
        });

    } catch (e) {
        console.log(e);
        return res.json({ success: 0 });
    }
});


// DELETE CATEGORY

app.delete(
    '/api/delcat/:id/:picname',
    verifytoken,
    verifyAdmin,
    async (req, res) => {
        try {
            const result = await CategoryModel.deleteOne({
                _id: req.params.id
            });

            if (result.deletedCount === 1) {

                if (req.params.picname !== 'defaultpic.jpg') {
                    const imagePath = path.join(
                        uploadDir,
                        path.basename(req.params.picname)
                    );

                    if (fs.existsSync(imagePath)) {
                        fs.unlinkSync(imagePath);
                    }
                }

                return res.json({ success: 1 });
            }

            return res.json({ success: 0 });

        } catch (e) {
            console.log(e);
            return res.json({ success: -1 });
        }
    }
);


// ============================================================
// SUBCATEGORY APIs
// ============================================================


// ADD SUBCATEGORY

app.post(
    '/api/addsubcategory',
    verifytoken,
    verifyAdmin,
    upload.single('pic'),
    async (req, res) => {
        try {
            const imagename = req.file
                ? req.file.filename
                : 'defaultpic.jpg';

            const newSubCategory = new SubCategoryModel({
                catid: req.body.cid,
                subcatname: req.body.scatname,
                picname: imagename
            });

            await newSubCategory.save();

            return res.json({ success: 1 });

        } catch (e) {
            console.log(e);
            return res.json({ success: 0 });
        }
    }
);


// GET SUBCATEGORY BY CATEGORY

app.get('/api/getsubcatbycat', async (req, res) => {
    try {
        const catid = req.query.catid;

        if (!catid) {
            return res.status(400).json({
                success: 0,
                message: 'Category ID is missing'
            });
        }

        const result = await SubCategoryModel.find({
            catid: catid
        });

        if (result.length === 0) {
            return res.status(200).json({
                success: 0,
                message: 'No subcategories found for this category',
                scdata: []
            });
        }

        return res.status(200).json({
            success: 1,
            scdata: result
        });

    } catch (e) {
        console.log('Get subcategories error:', e);

        return res.status(500).json({
            success: 0,
            message: e.message
        });
    }
});


// UPDATE SUBCATEGORY

app.put(
    '/api/updatesubcategory',
    verifytoken,
    verifyAdmin,
    upload.single('pic'),
    async (req, res) => {
        try {
            let imagename;

            if (req.file) {
                imagename = req.file.filename;

                if (
                    req.body.oldpicname &&
                    req.body.oldpicname !== 'defaultpic.jpg'
                ) {
                    const oldImagePath = path.join(
                        uploadDir,
                        path.basename(req.body.oldpicname)
                    );

                    if (fs.existsSync(oldImagePath)) {
                        fs.unlinkSync(oldImagePath);
                    }
                }

            } else {
                imagename = req.body.oldpicname;
            }

            const result = await SubCategoryModel.updateOne(
                { _id: req.body.scid },
                {
                    catid: req.body.cid,
                    subcatname: req.body.scatname,
                    picname: imagename
                }
            );

            if (result.modifiedCount === 1) {
                return res.json({ success: 1 });
            }

            return res.json({ success: 0 });

        } catch (e) {
            console.log(e);
            return res.json({ success: 0 });
        }
    }
);


// DELETE SUBCATEGORY

app.delete(
    '/api/deletesubcategory',
    verifytoken,
    verifyAdmin,
    async (req, res) => {
        try {
            console.log('Received scid:', req.body.scid);

            const result = await SubCategoryModel.deleteOne({
                _id: req.body.scid
            });

            console.log('MongoDB delete result:', result);

            if (result.deletedCount === 1) {
                return res.json({ success: 1 });
            }

            return res.json({ success: 0 });

        } catch (e) {
            console.log('DELETE SUBCATEGORY ERROR:', e);

            return res.json({ success: 0 });
        }
    }
);// ================= CART APIs =================
// ================= PRODUCT APIs =================

// Add Product
app.post('/api/addproduct', verifytoken, verifyAdmin, upload.single('file'), async (req, res) => {
    try {
        const {
            cid,
            subcatid,
            pname,
            rate,
            discount,
            description,
            stock,
            featured
        } = req.body;

        const product = new ProductModel({
            catid: cid,
            subcatid,
            prodname: pname,
            rate,
            discount,
            description,
            stock,
            featured,
            picname: req.file ? req.file.filename : ''
        });

        await product.save();

        res.json({ success: 1, message: 'Product added successfully' });

    } catch (err) {
        console.log(err);
        res.json({ success: 0, message: 'Unable to add product' });
    }
});


// Get Products By SubCategory
app.get('/api/getprodsbysubcat', async (req, res) => {
    try {
        const result = await ProductModel.find({
            subcatid: req.query.cid
        });

        res.json({ success: 1, prodsdata: result });

    } catch (err) {
        console.log(err);
        res.json({ success: 0, prodsdata: [] });
    }
});


// Get Featured Products
app.get('/api/getfeatprods', async (req, res) => {
    try {
        const result = await ProductModel.find({
            featured: 'Yes'
        }).limit(6);

        res.json({ success: 1, prodsdata: result });

    } catch (err) {
        console.log(err);
        res.json({ success: 0, prodsdata: [] });
    }
});


// Get Product Details By ID
app.get('/api/getproddetailsbyid/:pid', async (req, res) => {
    try {
        const result = await ProductModel.findById(req.params.pid);

        if (!result) {
            return res.json({ success: 0, message: 'Product not found' });
        }

        res.json({ success: 1, proddata: result });

    } catch (err) {
        console.log(err);
        res.json({ success: 0, message: 'Unable to fetch product details' });
    }
});


// Search Products
app.get('/api/searchproducts', async (req, res) => {
    try {
        const searchText = (req.query.s || '').trim();

        if (!searchText) {
            return res.json({ success: 1, prodsdata: [] });
        }

        const escapedText = searchText.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

        const result = await ProductModel.find({
            prodname: { $regex: escapedText, $options: 'i' }
        });

        res.json({ success: 1, prodsdata: result });

    } catch (err) {
        console.log(err);
        res.json({ success: 0, prodsdata: [] });
    }
});


// Update Product
app.put('/api/updateproduct/:id', verifytoken, verifyAdmin, upload.single('file'), async (req, res) => {
    try {
        const product = await ProductModel.findById(req.params.id);

        if (!product) {
            return res.json({ success: 0, message: 'Product not found' });
        }

        const {
            pname,
            rate,
            discount,
            description,
            featured,
            stock
        } = req.body;

        product.prodname = pname;
        product.rate = rate;
        product.discount = discount;
        product.description = description;
        product.featured = featured;
        product.stock = stock;

        if (req.file) {
            const oldImage = product.picname;
            product.picname = req.file.filename;

            if (oldImage) {
                const oldPath = path.join(uploadDir, path.basename(oldImage));

                if (fs.existsSync(oldPath)) {
                    fs.unlinkSync(oldPath);
                }
            }
        }

        await product.save();

        res.json({ success: 1, message: 'Product updated successfully' });

    } catch (err) {
        console.log(err);
        res.json({ success: 0, message: 'Unable to update product' });
    }
});


// Delete Product
app.delete('/api/delprod/:id', verifytoken, verifyAdmin, async (req, res) => {
    try {
        const product = await ProductModel.findByIdAndDelete(req.params.id);

        if (!product) {
            return res.json({ success: 0, message: 'Product not found' });
        }

        if (product.picname) {
            const imagePath = path.join(uploadDir, path.basename(product.picname));

            if (fs.existsSync(imagePath)) {
                fs.unlinkSync(imagePath);
            }
        }

        res.json({ success: 1, message: 'Product deleted successfully' });

    } catch (err) {
        console.log(err);
        res.json({ success: 0, message: 'Unable to delete product' });
    }
});


// ================= END PRODUCT APIs =================
// Add To Cart
app.post('/api/addTocart', verifytoken, async (req, res) => {
    try {
        const {
            prodid,
            picname,
            pname,
            rcost,
            qty,
            tc,
            uname
        } = req.body;

        const cart = new CartModel({
            prodid,
            picname,
            prodname: pname,
            rate: rcost,
            qty,
            tcost: tc,
            username: uname
        });

        await cart.save();

        res.json({ success: 1, message: 'Product added to cart' });

    } catch (err) {
        console.log(err);
        res.json({ success: 0, message: 'Unable to add product to cart' });
    }
});


// Get Cart
app.get('/api/getcart', verifytoken, async (req, res) => {
    try {
        const result = await CartModel.find({
            username: req.user.uname
        });

        res.json({ success: 1, cartdata: result });

    } catch (err) {
        console.log(err);
        res.json({ success: 0, cartdata: [] });
    }
});


// Delete Cart Item
app.delete('/api/deletecartitem/:id', verifytoken, async (req, res) => {
    try {
        const result = await CartModel.findOneAndDelete({
            _id: req.params.id,
            username: req.user.uname
        });

        if (!result) {
            return res.json({ success: 0, message: 'Cart item not found' });
        }

        res.json({ success: 1, message: 'Cart item deleted successfully' });

    } catch (err) {
        console.log(err);
        res.json({ success: 0, message: 'Unable to delete cart item' });
    }
});
// ================= ORDER APIs =================

// Save Order
app.post('/api/saveorder', verifytoken, async (req, res) => {
    try {
        const cartitems = await CartModel.find({
            username: req.body.uname
        });

        if (cartitems.length === 0) {
            return res.json({
                success: 0,
                message: 'Your cart is empty'
            });
        }

        const currentDateUTC = new Date();
        currentDateUTC.setHours(currentDateUTC.getHours() + 5.5);

        const order = new OrderModel({
            uname: req.body.uname,
            billamt: req.body.billamt,
            pmode: req.body.pmode,
            cardinfo: req.body.cardinfo,
            address: req.body.addr,
            orderdate: currentDateUTC,
            status: 'Order Confirmed, Processing',
            orderitems: cartitems
        });

        await order.save();

        // Reduce product stock
        for (const item of cartitems) {
            await ProductModel.findByIdAndUpdate(
                item.prodid,
                { $inc: { stock: -Number(item.qty) } }
            );
        }

        // Empty cart after successful order
        await CartModel.deleteMany({
            username: req.body.uname
        });

        res.json({
            success: 1,
            message: 'Order placed successfully'
        });

    } catch (err) {
        console.log(err);
        res.json({
            success: 0,
            message: 'Unable to save order'
        });
    }
});


// Fetch Order Summary
app.get('/api/fetchordersummary', async (req, res) => {
    try {
        const result = await OrderModel.findOne({
            uname: req.query.uname
        }).sort({ orderdate: -1 });

        if (!result) {
            return res.json({
                success: 0,
                ordersdata: []
            });
        }

        res.json({
            success: 1,
            ordersdata: result
        });

    } catch (err) {
        console.log(err);
        res.json({
            success: 0,
            ordersdata: []
        });
    }
});


// Get User Orders
app.get('/api/getuserorders', verifytoken, async (req, res) => {
    try {
        const result = await OrderModel.find({
            uname: req.query.un
        }).sort({ orderdate: -1 });

        res.json({
            success: 1,
            ordersdata: result
        });

    } catch (err) {
        console.log(err);
        res.json({
            success: 0,
            ordersdata: []
        });
    }
});


// Get All Orders (Admin)
app.get('/api/getorders', verifytoken, verifyAdmin, async (req, res) => {
    try {
        const result = await OrderModel.find().sort({
            orderdate: -1
        });

        res.json({
            success: 1,
            ordersdata: result
        });

    } catch (err) {
        console.log(err);
        res.json({
            success: 0,
            ordersdata: []
        });
    }
});


// Get Order Items (Admin)
app.get('/api/getorderitems', verifytoken, verifyAdmin, async (req, res) => {
    try {
        const result = await OrderModel.findOne({
            _id: req.query.orderid
        });

        if (!result) {
            return res.json({
                success: 0,
                items: []
            });
        }

        res.json({
            success: 1,
            items: result.orderitems
        });

    } catch (err) {
        console.log(err);
        res.json({
            success: 0,
            items: []
        });
    }
});


// Update Order Status (Admin)
app.put('/api/updatestatus', verifytoken, verifyAdmin, async (req, res) => {
    try {
        const result = await OrderModel.findByIdAndUpdate(
            req.body.id,
            { status: req.body.newstatus },
            { new: true }
        );

        if (!result) {
            return res.json({
                success: 0,
                message: 'Order not found'
            });
        }

        res.json({
            success: 1,
            message: 'Order status updated successfully'
        });

    } catch (err) {
        console.log(err);
        res.json({
            success: 0,
            message: 'Unable to update order status'
        });
    }
});
// ================= CONTACT US API =================

app.post('/api/contactus', verifyCaptcha, async (req, res) => {
    try {
        const {
            name,
            message
        } = req.body;

        const email = req.body.email || req.body.em;
        const phone = req.body.phone || req.body.ph;

        const contact = new ContactModel({
            name,
            email,
            phone,
            message
        });

        await contact.save();

        const mailOptions = {
            from: process.env.SMTP_UNAME,
            to: process.env.SMTP_Contact_Email,
            replyTo: email,
            subject: 'New Contact Us Message',
            text: `
Name: ${name}
Email: ${email}
Phone: ${phone}
Message: ${message}
            `
        };

        await transporter.sendMail(mailOptions);

        res.json({
            success: 1,
            message: 'Your message has been sent successfully'
        });

    } catch (err) {
        console.log('Contact Us Error:', err);

        res.json({
            success: 0,
            message: 'Unable to send your message'
        });
    }
});

// ================= END CONTACT US API =================
// ================= WEATHER API =================

app.get('/api/weather/:city', verifytoken, async (req, res) => {
    try {
        const city = req.params.city;

        const response = await axios.get(
            'https://api.openweathermap.org/data/2.5/weather',
            {
                params: {
                    q: city,
                    appid: process.env.WEATHER_API_KEY,
                    units: 'metric'
                }
            }
        );

        res.json({
            success: 1,
            weatherdata: response.data
        });

    } catch (err) {
        console.log('Weather API Error:', err.response?.data || err.message);

        res.json({
            success: 0,
            message: 'Unable to fetch weather information'
        });
    }
});

app.listen(port, () => {
  console.log(`Server running on port ${port}`)
})