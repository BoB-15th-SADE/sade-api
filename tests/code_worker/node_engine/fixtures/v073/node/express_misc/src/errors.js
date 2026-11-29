class ValidationError extends Error {
  get status() { return 422; }
}
module.exports = { ValidationError };
