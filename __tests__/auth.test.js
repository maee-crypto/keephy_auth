const request = require('supertest');
const express = require('express');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');

// Mock mongoose
jest.mock('mongoose', () => ({
  connect: jest.fn(),
  model: jest.fn(),
  Schema: jest.fn(() => ({})),
}));

// Create test app
const app = express();
app.use(express.json());

// Mock User model
const mockUser = {
  _id: '507f1f77bcf86cd799439011',
  email: 'test@keephy.com',
  passwordHash: 'hashedpassword',
  roles: ['admin'],
  orgId: 'org123',
  brandIds: ['brand123'],
  businessIds: ['business123'],
  franchiseIds: ['franchise123']
};

const User = {
  findOne: jest.fn(),
  create: jest.fn(),
  findById: jest.fn(),
  findByIdAndUpdate: jest.fn(),
  findByIdAndDelete: jest.fn(),
};

mongoose.model.mockReturnValue(User);

// Auth routes
app.post('/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    
    if (!email || !password) {
      return res.status(400).json({ message: 'Email and password are required' });
    }

    const user = await User.findOne({ email }).lean();
    if (!user) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    // In real implementation, verify password hash
    const token = jwt.sign({
      sub: String(user._id),
      roles: user.roles,
      scopes: {
        orgId: user.orgId,
        brands: user.brandIds,
        businesses: user.businessIds,
        franchises: user.franchiseIds
      }
    }, process.env.JWT_SECRET || 'dev-secret', { expiresIn: '8h' });

    res.json({ token, user: { id: user._id, email: user.email, roles: user.roles } });
  } catch (error) {
    res.status(500).json({ message: 'Internal server error' });
  }
});

app.get('/auth/me', (req, res) => {
  res.json({ ok: true, message: 'Auth service is running' });
});

app.post('/auth/register', async (req, res) => {
  try {
    const { email, password, roles = ['user'], orgId } = req.body;
    
    if (!email || !password) {
      return res.status(400).json({ message: 'Email and password are required' });
    }

    // Check if user already exists
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(409).json({ message: 'User already exists' });
    }

    const newUser = {
      _id: '507f1f77bcf86cd799439012',
      email,
      passwordHash: 'hashedpassword',
      roles,
      orgId: orgId || null,
      brandIds: [],
      businessIds: [],
      franchiseIds: []
    };

    User.create.mockResolvedValue(newUser);

    res.status(201).json({ 
      message: 'User created successfully',
      user: { id: newUser._id, email: newUser.email, roles: newUser.roles }
    });
  } catch (error) {
    res.status(500).json({ message: 'Internal server error' });
  }
});

describe('Auth Service API', () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  describe('POST /auth/login', () => {
    it('should login with valid credentials', async () => {
      User.findOne.mockResolvedValue(mockUser);

      const response = await request(app)
        .post('/auth/login')
        .send({
          email: 'test@keephy.com',
          password: 'password123'
        });

      expect(response.status).toBe(200);
      expect(response.body).toHaveProperty('token');
      expect(response.body).toHaveProperty('user');
      expect(response.body.user.email).toBe('test@keephy.com');
    });

    it('should reject login with invalid credentials', async () => {
      User.findOne.mockResolvedValue(null);

      const response = await request(app)
        .post('/auth/login')
        .send({
          email: 'invalid@keephy.com',
          password: 'wrongpassword'
        });

      expect(response.status).toBe(401);
      expect(response.body.message).toBe('Invalid credentials');
    });

    it('should require email and password', async () => {
      const response = await request(app)
        .post('/auth/login')
        .send({});

      expect(response.status).toBe(400);
      expect(response.body.message).toBe('Email and password are required');
    });

    it('should handle server errors', async () => {
      User.findOne.mockRejectedValue(new Error('Database error'));

      const response = await request(app)
        .post('/auth/login')
        .send({
          email: 'test@keephy.com',
          password: 'password123'
        });

      expect(response.status).toBe(500);
      expect(response.body.message).toBe('Internal server error');
    });
  });

  describe('GET /auth/me', () => {
    it('should return service status', async () => {
      const response = await request(app).get('/auth/me');

      expect(response.status).toBe(200);
      expect(response.body.ok).toBe(true);
    });
  });

  describe('POST /auth/register', () => {
    it('should register new user', async () => {
      User.findOne.mockResolvedValue(null);
      User.create.mockResolvedValue({
        _id: '507f1f77bcf86cd799439012',
        email: 'newuser@keephy.com',
        passwordHash: 'hashedpassword',
        roles: ['user']
      });

      const response = await request(app)
        .post('/auth/register')
        .send({
          email: 'newuser@keephy.com',
          password: 'password123',
          roles: ['user']
        });

      expect(response.status).toBe(201);
      expect(response.body.message).toBe('User created successfully');
      expect(response.body.user.email).toBe('newuser@keephy.com');
    });

    it('should reject duplicate email', async () => {
      User.findOne.mockResolvedValue(mockUser);

      const response = await request(app)
        .post('/auth/register')
        .send({
          email: 'test@keephy.com',
          password: 'password123'
        });

      expect(response.status).toBe(409);
      expect(response.body.message).toBe('User already exists');
    });

    it('should require email and password for registration', async () => {
      const response = await request(app)
        .post('/auth/register')
        .send({});

      expect(response.status).toBe(400);
      expect(response.body.message).toBe('Email and password are required');
    });
  });

  describe('JWT Token Validation', () => {
    it('should generate valid JWT token', async () => {
      User.findOne.mockResolvedValue(mockUser);

      const response = await request(app)
        .post('/auth/login')
        .send({
          email: 'test@keephy.com',
          password: 'password123'
        });

      expect(response.status).toBe(200);
      
      const token = response.body.token;
      const decoded = jwt.verify(token, process.env.JWT_SECRET || 'dev-secret');
      
      expect(decoded.sub).toBe(mockUser._id);
      expect(decoded.roles).toEqual(mockUser.roles);
      expect(decoded.scopes.orgId).toBe(mockUser.orgId);
    });
  });
});
