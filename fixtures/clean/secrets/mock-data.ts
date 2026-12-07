// Made-up data: dictionary words, separators and a few digits around a
// credential word, and names that say the value is not real.
const MOCK_UNVERIFIED_PASSWORD = 'password123';
const FAKE_API_KEY = 'Zx81mmLpx0WbQr77';
const TEST_DB_PASSWORD = 'Hq7pLm20xZwRt5';

export const session = { token: 'mock-token-seed' };
export const auth = { type: 'bearer', token: 'real-token' };
export const upstream = 'https://svc:secret-token@upstream.internal/v1';

export { MOCK_UNVERIFIED_PASSWORD, FAKE_API_KEY, TEST_DB_PASSWORD };
