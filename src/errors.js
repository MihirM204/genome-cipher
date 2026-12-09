export class GenomeCipherError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'GenomeCipherError';
    this.code = code;
  }
}

export const AUTH_MESSAGE = 'Could not decode: wrong passphrase or key, or the sequence was changed beyond repair.';
