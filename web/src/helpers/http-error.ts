class HTTPError extends Error {
  // error message
  message: string;
  status?: number;
  exception?: boolean;
  category?: string;
  code?: string;
  data?: unknown;
  totpRequired?: boolean;
  constructor(message: string) {
    super(message);
    this.message = message;
  }
}

export default HTTPError;
