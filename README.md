```markdown
# Chatbot - Backend for Frontend (BFF)

This project is a Backend for Frontend (BFF) developed in Python with Flask. It acts as a security intermediary between the client (Angular) and the main microservice (Spring Boot).

## Architecture

This BFF is the intermediate layer in the architecture:

**Angular (UI) → Python BFF (Gateway/Security) → Spring Boot (Business Logic)**

## Responsibilities

-   **Client Authentication:** Provides a public endpoint (`/api/auth`) that generates a short-lived session JWT for authorized clients.
-   **Security and Signing:** Intercepts client requests, validates their session JWT, and if valid, generates an HMAC-SHA256 signature using a shared secret before forwarding the request to the backend.
-   **Protection:** Implements a `Rate Limiter` to protect services against abuse or Denial of Service (DoS) attacks.
-   **Abstraction:** Hides backend complexity and secrets from the client. The API Key and API Secret are never exposed to the browser.

## How to Run

### Prerequisites
-   Python 3
-   Pip

### Setup
1.  Create a virtual environment: `python3 -m venv venv`
2.  Activate the environment: `source venv/bin/activate`
3.  Install dependencies: `pip install -r requirements.txt`
4.  Create a `.env` file in the root directory with the following variables:
    -   `API_KEY`: The public key to be sent to the backend.
    -   `API_SECRET`: The shared secret to generate the HMAC signature.
    -   `JWT_SECRET`: The secret to sign session JWTs.
    -   `API_URL`: The Spring Boot backend URL (e.g. `http://localhost:8080`).

### Running
```bash
python main.py
```
```