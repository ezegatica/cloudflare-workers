const BASE_HEADERS = {
  "Content-Type": "text/plain",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Access-Control-Allow-Methods": "GET, HEAD, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

export class LoginFailedException extends Response {
  constructor() {
    super("Your email and passwords do not match", {
      status: 401,
      headers: BASE_HEADERS,
    });
  }
}

export class WrongMethodException extends Response {
  constructor() {
    super("Only POST requests are allowed", {
      status: 405,
      headers: BASE_HEADERS,
    });
  }
}

export class NotFoundException extends Response {
  constructor() {
    super("No encontre esa URL en mi sistema :(", {
      status: 404,
      headers: BASE_HEADERS,
    });
  }
}

export class WrongProtocolException extends Response {
  constructor() {
    super("Only HTTPS connections are allowed", {
      status: 400,
      headers: BASE_HEADERS,
    });
  }
}

export class EmptyBodyException extends Response {
  constructor() {
    super("Body invalido", {
      status: 400,
      headers: BASE_HEADERS,
    });
  }
}

export class UnauthorizedException extends Response {
  constructor() {
    super("Token invalido", {
      status: 401,
      headers: BASE_HEADERS,
    });
  }
}

export class InternalServerErrorException extends Response {
  constructor() {
    super("Internal Server Error", {
      status: 500,
      headers: BASE_HEADERS,
    });
  }
}

export class MissingFieldsException extends Response {
  constructor() {
    super("Missing required fields", {
      status: 400,
      headers: BASE_HEADERS,
    });
  }
}