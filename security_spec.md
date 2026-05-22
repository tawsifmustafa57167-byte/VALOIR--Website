# Security Specifications - VALOIR Luxury Store

This document specifies the safety constraints, invariants, and threat-vector analysis for Firebase Firestore collections.

## 1. Data Invariants
1. **User Profiles (`/users/{userId}`)**:
   - A user profile can only be created by the authenticated owner of that exact UID.
   - Profile `email` must match the authenticated user's `request.auth.token.email`.
   - Structural values (orders count, total spent) are strictly controlled. Modifying these fields directly on user profiles is forbidden to prevent fraud.
   - Immutable fields: `id`, `email`, `createdAt`.

2. **Orders (`/orders/{orderId}`)**:
   - Every order must belong to an authenticated customer (`userId` field in the document must match `request.auth.uid`).
   - The user cannot set foreign UIDs as order owners (Identity Spoofing).
   - Once an order reaches a terminal status (e.g., `Delivered`), state shortcutting or post-purchase modification of tracking properties by client-side operations is strictly prohibited.
   - Quantities, prices, and totals must be non-negative numbers.

---

## 2. The "Dirty Dozen" Malicious Payloads

The following payloads represent specific penetration-testing vectors aimed at auditing and proving rule durability.

### Vulnerability Vector 1: Identity Spoofing (UID Injection)
1. **Malicious User Creation on Foreign UID**:
   - *Target*: `/users/hacker_uid`
   - *Payload*: `{ "id": "hacker_uid", "name": "Fake Admin", "email": "victim@domain.com" }` authenticated as `attacker_uid`.
2. **Placing Order as Victim account**:
   - *Target*: `/orders/poison_order_1`
   - *Payload*: `{ "id": "poison_order_1", "userId": "victim_uid", "total": 9999.00 }` authenticated as `attacker_uid`.

### Vulnerability Vector 2: Privilege Escalation
3. **Self-Elevating Admin Status in User Document**:
   - *Target*: `/users/attacker_uid`
   - *Payload*: `{ "id": "attacker_uid", "name": "Attacker", "email": "attacker@gmail.com", "isAdmin": true, "roles": ["Admin"] }`.

### Vulnerability Vector 3: Resource Poisoning & Value Injection
4. **Massive ID Injection**:
   - *Target*: `/users/A_VERY_LONG_STRING_REPEATED_1000_TIMES_DESIGNED_TO_EXHAUST_STORAGE_OR_CAUSE_DENIAL_OF_WALLET`
5. **Negative Values or Ghost Pricing**:
   - *Target*: `/orders/cheat_order`
   - *Payload*: `{ "id": "cheat_order", "userId": "attacker_uid", "total": -15000.00, "subtotal": -15000.00, "status": "Pending" }`.

### Vulnerability Vector 4: Arbitrary Key Injection ("Shadow Updates")
6. **Ghost Attribute Addition on Profile**:
   - *Target*: `/users/attacker_uid`
   - *Payload*: `{ "id": "attacker_uid", "name": "Attacker", "isPremiumWhiteGloveVip": true }` to inject unwhitelisted keys.
7. **Ghost Key Injection on Orders**:
   - *Target*: `/orders/order_123`
   - *Payload*: `{ "id": "order_123", "userId": "attacker_uid", "cheatCode": "FREE_ITEMS_BY_EXPLOIT" }`.

### Vulnerability Vector 5: State Shortcutting (Illegal Transitions)
8. **Advancing Order Status Directly to Delivered**:
   - *Target*: `/orders/new_order_456`
   - *Payload*: `{ "status": "Delivered" }` updated by owner instead of internal couriers.
9. **Modifying Immortal Fields after Creation**:
   - *Target*: `/orders/existing_order` (initially with `createdAt = Aug 2026`)
   - *Payload*: `{ "createdAt": "Jan 2000" }` to bypass chronological tracking.

### Vulnerability Vector 6: Secure Query Scraping (PII Protection)
10. **Blanket Read Request**:
    - *Request*: Querying ALL documents in `/users` collection without filtering for own profile.
11. **Arbitrary Order Read**:
    - *Request*: Querying all documents in `/orders` of foreign users.

### Vulnerability Vector 7: Relational Sync Breaking
12. **Subcollection Hijacking / Incomplete Transactions**:
    - *Target*: Spurious order created without corresponding authenticated registration.

---

## 3. Test Cases Configuration
Since we are using direct client authentication, our Firestore rules must prevent these payloads by validating keys, verifying UIDs match `request.auth.uid`, and asserting string-limiting size properties.
