"""
Flask-based proxy and session token service.

Features:
- CORS-enabled Flask API.
- Rate-limited endpoints using Flask-Limiter.
- Public authentication endpoint that issues short-lived JWT session tokens.
- Secure proxy endpoint that:
    - Validates incoming JWT (Bearer token).
    - Signs requests to a downstream backend using HMAC (timestamp + API secret).
    - Forwards the request and returns the backend JSON response.

Environment variables:
- API_KEY: Public API key used to call the backend.
- API_SECRET: Secret key used to compute HMAC signatures.
- API_URL: Base URL of the downstream backend service.
- JWT_SECRET: Secret for signing and verifying session JWTs.

Security layers:
1) Client must obtain a JWT from /api/auth and include it as Authorization: Bearer <token>.
2) Server signs outbound requests to the backend via HMAC to prevent tampering/replay.
"""

import os
import requests
from flask import Flask, jsonify, request
from flask_cors import CORS
from dotenv import load_dotenv
import time
import hmac
import hashlib
import base64
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import jwt
from datetime import datetime, timedelta, timezone

load_dotenv()
app = Flask(__name__)
CORS(app)

# Global rate limiter using client IP as the key function
limiter = Limiter(get_remote_address, app=app)

API_KEY = os.environ.get('API_KEY')
API_SECRET = os.environ.get('API_SECRET')
BACKEND_API_URL = os.environ.get('API_URL')
JWT_SECRET = os.environ.get('JWT_SECRET')


@app.route('/api/auth', methods=['POST'])
@limiter.limit("5 per minute")
def create_token():
        """
        Issue a short-lived session JWT for the web client.

        Request:
            - No body required.

        Behavior:
            - Creates a JWT with subject 'chatbot-web-client'.
            - Sets issued-at (iat) to now and expiration (exp) to +1 hour.
            - Signs the token with HS256 using JWT_SECRET.

        Response:
            - 200: {"token": "<jwt>"} on success.
            - 500: {"error": "..."} on failure.
        """
        print("--> Session token request received.")
        try:
                payload = {
                        'sub': 'chatbot-web-client',
                        'iat': datetime.now(timezone.utc),
                        'exp': datetime.now(timezone.utc) + timedelta(hours=1)
                }
                token = jwt.encode(payload, JWT_SECRET, algorithm="HS256")
                print("<-- Session token generated and returned.")
                return jsonify({'token': token})
        except Exception as e:
                print(f"<-- ERROR generating token: {e}")
                return jsonify({"error": "Failed to generate token"}), 500


@app.route('/api/v1/<path:path>', methods=['GET', 'POST', 'PUT', 'DELETE'])
@limiter.limit("10 per minute")
def proxy(path):
        """
        Secure proxy to the backend API.

        Requirements:
            - Authorization header with a valid Bearer JWT issued by /api/auth.

        Behavior:
            - Validates the JWT (HS256 with JWT_SECRET).
            - Computes an HMAC signature using API_SECRET and the current timestamp (ms).
            - Forwards the request to BACKEND_API_URL/api/v1/<path> with headers:
                    X-Api-Key, X-Timestamp, X-Signature, Content-Type: application/json.
            - Passes through query params and JSON body.
            - Returns JSON from the backend with the same status code.

        Responses:
            - 200-299: Backend JSON and status code.
            - 401: Missing/expired/invalid JWT.
            - 503 or backend status: Communication errors with details.
        """
        print(f"--> Proxy request received for route: v1/{path}")

        # Validate JWT from Authorization header
        auth_header = request.headers.get('Authorization')
        if not auth_header or not auth_header.startswith('Bearer '):
                return jsonify({"error": "Authorization header (Bearer token) is required"}), 401

        token = auth_header.split(' ')[1]
        try:
                jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
                print("--> JWT is valid.")
        except jwt.ExpiredSignatureError:
                return jsonify({"error": "Token has expired"}), 401
        except jwt.InvalidTokenError:
                return jsonify({"error": "Invalid token"}), 401

        # Compute HMAC signature for backend request
        timestamp = str(int(time.time() * 1000))
        hmac_obj = hmac.new(
                key=API_SECRET.encode('utf-8'),
                msg=timestamp.encode('utf-8'),
                digestmod=hashlib.sha256
        )
        signature = base64.b64encode(hmac_obj.digest()).decode('utf-8')

        headers_to_backend = {
                'X-Api-Key': API_KEY,
                'X-Timestamp': timestamp,
                'X-Signature': signature,
                'Content-Type': 'application/json'
        }

        try:
                backend_url = f"{BACKEND_API_URL}/api/v1/{path}"
                print(f"--> Forwarding signed request to: {backend_url}")
                response = requests.request(
                        method=request.method,
                        url=backend_url,
                        headers=headers_to_backend,
                        json=request.get_json(silent=True),
                        params=request.args
                )
                response.raise_for_status()
                print("<-- Success. Returning response to frontend.")
                return jsonify(response.json()), response.status_code

        except requests.exceptions.RequestException as e:
                print(f"<-- ERROR calling backend: {e}")
                error_text = e.response.text if e.response else "Backend service is unavailable."
                status_code = e.response.status_code if e.response else 503
                return jsonify({
                        "error": "Error communicating with the backend service",
                        "details": error_text
                }), status_code


if __name__ == '__main__':
        app.run(port=3000, debug=True)