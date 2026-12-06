1. AuthService ma być zbudowany w jak najprostszy sposób bez zbędnym dodatków.
2. chcemy osiągnąć sukces:
Create two roles: admin and user. Admin should have an access to all endpoints. Admin could add, view, delete and update items, view and activate/deactivate users, view all orders, all cards, and all payments. User should have an access only to his resources (user info, cards, orders and payments in next tasks)

Add endpoints: create token, validate token, refresh token and save user credentials

Use login/password for Authentication (Login endpoint should return JWT tokens: access and refresh)

Store login/password in additional DB (store hashed passwords using BCrypt with unique salt for each password)

Use JWT to implement Authorization for all endpoints in User Service

JWT token should contain user id and role. Get user id from token when you need it in specific endpoints for user role

Catch all security exceptions

Create Docker file of the service
przy najmniejszym nakładzie pracy i najmniejszym stopniu złożoności
