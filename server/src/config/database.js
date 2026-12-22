import mongoose from 'mongoose';
import env from './env.js';

const READY_STATES = {
  0: 'disconnected',
  1: 'connected',
  2: 'connecting',
  3: 'disconnecting',
};

export async function connectDatabase() {
  mongoose.set('strictQuery', true);

  await mongoose.connect(env.mongoUri, {
    // Build indexes explicitly in production rather than automatically at boot.
    autoIndex: !env.isProduction,
  });

  console.log(`[db] Connected to MongoDB (${mongoose.connection.name})`);
}

export async function disconnectDatabase() {
  if (mongoose.connection.readyState !== 0) {
    await mongoose.disconnect();
    console.log('[db] Disconnected from MongoDB');
  }
}

export function getDatabaseStatus() {
  const state = mongoose.connection.readyState;
  return READY_STATES[state] || 'unknown';
}
