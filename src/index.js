import express from 'express';
import mongoose from 'mongoose';
import jwt from 'jsonwebtoken';
import pino from 'pino';
import pinoHttp from 'pino-http';

const app = express();
const logger = pino({ level: process.env.LOG_LEVEL || 'info' });
app.use(express.json());
app.use(pinoHttp({ logger }));

const MONGO_URI = process.env.MONGO_URI || 'mongodb://localhost:27017/keephy_auth';
await mongoose.connect(MONGO_URI);

const userSchema = new mongoose.Schema({
  email: String,
  passwordHash: String,
  roles: [String],
  orgId: String,
  brandIds: [String],
  businessIds: [String],
  franchiseIds: [String]
});
const User = mongoose.model('User', userSchema);

app.post('/auth/login', async (req, res) => {
  const { email } = req.body;
  const user = await User.findOne({ email }).lean();
  if (!user) return res.status(401).json({ message: 'Invalid credentials' });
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
  res.json({ token });
});

app.get('/auth/me', (req, res) => res.json({ ok: true }));

const port = Number(process.env.PORT || 7001);
app.listen(port, () => logger.info({ port }, 'auth-rbac listening'));


