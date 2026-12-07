// Values that look like credentials stay at the detector's confidence.
const password = "Xk29fjq0LmZq";
export const service = { apiKey: "Rt6vBn3mQz8Lp1Xw" };
export const database = "postgres://app:Xk29fjq0LmZq@db.internal:5432/app";
// A value without a credential word is not made-up data.
const secret = "hunter2-prod";
// A passphrase of random letters behind a credential word is not either.
const token = "token-xkcdqwrtplm";

/*
 * In a comment the same line is one step lower, not gone:
 * password = "Xk29fjq0LmZq"
 */
export { password, secret, token };
