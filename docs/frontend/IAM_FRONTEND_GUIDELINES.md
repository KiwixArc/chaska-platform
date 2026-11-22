# Directriz de Integración Frontend: Módulo IAM (Identity & Access Management)
**Plataforma Ch'asca — Zero Trust Architecture (NIST SP 800-207) & DNIe 3.0 (PKCS#11)**

---

## 1. Direcciones de Red y Protocolos de Comunicación

El frontend (SPA React) interactúa en un esquema de **Zero Trust Híbrido** comunicándose con dos entidades distintas:

| Entidad | Protocolo | Dirección / URL Base | Descripción |
| :--- | :--- | :--- | :--- |
| **Backend Ch'asca API** | `HTTPS` (REST JSON) | `https://api.chasca.ngo` (Prod)<br>`http://localhost:8080` (Dev) | API REST Spring Boot 3 modular. Todos los endpoints de IAM residen bajo el prefijo `/api/v1`. |
| **Agente Local KILLAgent** | `WSS` / `WS` (WebSocket) | `wss://127.0.0.1:3000` (Loopback seguro) | Daemon local Java 17 / PKCS#11 que interactúa directamente con el chip criptográfico del DNIe 3.0 y el lector de tarjetas inteligentes en la estación del usuario. |
| **Cloudflare Edge** | `HTTPS` / `mTLS` | `https://app.chasca.ngo` | Cloudflare Pages (distribución de la SPA) y Cloudflare Access (terminación mTLS opcional con certificado RENIEC). |

> [!IMPORTANT]
> **Aislamiento Cero Confianza (Zero Trust):**
> 1. El backend **nunca** se conecta directamente con el agente local (`KILLAgent`). La SPA web actúa como puente seguro entre el daemon local y la API institucional.
> 2. El **PIN del DNIe nunca viaja por la red ni toca el backend**. Es solicitado y procesado exclusivamente en la estación local mediante diálogo nativo seguro por el driver PKCS#11.

---

## 2. Protocolo de Autenticación Zero Trust en 2 Fases

La autenticación en Ch'asca requiere la conjunción estricta de dos factores: **Credenciales Institucionales** (Factor Conocimiento) y **Criptograma de Hardware DNIe 3.0** (Factor Posesión/Hardware).

```mermaid
sequenceDiagram
    autonumber
    actor Usuario
    participant SPA as Frontend (React SPA)
    participant Agent as KILLAgent (wss://127.0.0.1:3000)
    participant API as Backend IAM (/api/v1)
    participant RENIEC as RENIEC OCSP/CRL

    Note over SPA,Agent: Paso Previo: Conexión WebSocket establecida (obtiene wsConnectionId)
    Usuario->>SPA: 1. Ingresa usuario y contraseña
    SPA->>API: POST /api/v1/authentication/challenges { username, password }
    Note over API: Valida credenciales contra cuenta activa
    API-->>SPA: 201 Created: { challengeId, nonce, expiresAt (TTL 3 min) }

    SPA->>Agent: Envía Nonce a firmar vía WS { action: "SIGN_NONCE", nonce }
    Agent->>Usuario: Cuadro nativo Windows: Solicita PIN del DNIe 3.0
    Usuario->>Agent: Ingresa PIN en hardware
    Note over Agent: Chip DNIe firma el Nonce con su clave privada interna
    Agent-->>SPA: Retorna { signedNonce, clientCertificatePem, wsConnectionId }

    SPA->>API: POST /api/v1/authentication/sign-in { nonce, signedNonce, clientCertificatePem, wsConnectionId }
    Note over API: Filtro A: Valida criptograma matemático del Nonce<br/>Filtro B: Valida DNI del certificado contra Cuenta y Perfil User<br/>Filtro C: Consulta OCSP/CRL a RENIEC (vigencia/no revocación)
    API->>RENIEC: Consulta estado de revocación del certificado
    RENIEC-->>API: Certificado Válido (GOOD)
    Note over API: Registra HardwareTokenSession activa y emite Bearer JWT
    API-->>SPA: 200 OK: AuthenticatedSessionResource (accessToken, roles, permissions, hwSessionId)
    
    loop Heartbeat cada 30-45 segundos
        SPA->>API: PATCH /api/v1/hardware-token-sessions/{sessionId} (Bearer JWT)
        API-->>SPA: 200 OK (heartbeat renovado)
    end
```

---

## 3. Autenticación Bearer JWT y Cabeceras HTTP

Una vez completada la **Fase 2**, la API devuelve un token **Stateless Bearer JWT** en `accessToken`. Todas las peticiones subsecuentes deben incluir las siguientes cabeceras:

### 3.1. Cabecera Estándar de Autorización
```http
Authorization: Bearer <accessToken>
```

### 3.2. Estructura y Claims del JWT
El token JWT firmado con HMAC-SHA256 (`HS256`) tiene una validez por defecto de **1800 segundos (30 minutos)**. Su payload incluye:

| Claim | Tipo | Ejemplo | Descripción |
| :--- | :--- | :--- | :--- |
| `sub` | `UUID` | `"3fa85f64-5717-4562-b3fc-2c963f66afa6"` | Identificador único de la **Cuenta IAM** (`accountId`). |
| `userId` | `UUID` | `"8b124a90-1234-4c89-9a11-7e551f22bcb1"` | Identificador del **Colaborador** en el Directorio (`userId`). |
| `username` | `String` | `"carlos.mendoza"` | Nombre de usuario institucional. |
| `documentNumber` | `String` | `"47859201"` | DNI peruano de 8 dígitos verificado desde el chip DNIe 3.0. |
| `departmentId` | `Integer` | `1` | ID del departamento organizacional asignado. |
| `businessProfile` | `String` | `"Human Resources Manager"` | Nombre del perfil de cargo institucional asignado. |
| `roles` | `Array<String>` | `["ADMINISTRATOR", "SIGNER"]` | Arquetipos macro de gobernanza y enrutamiento en UI (`RoleType`). |
| `permissions` | `Array<String>` | `["accounts:create", "users:read", "documents:sign"]` | Capacidades atómicas (`SystemPermission`) para control fino de UI/botones. |
| `hardwareSessionId` | `UUID` | `"c1234567-89ab-4cde-f012-3456789abcde"` | ID de la sesión de tarjeta inteligente activa. |
| `wsConnectionId` | `String` | `"ws-killagent-local-9921b"` | Identificador de la conexión WebSocket del agente local. |
| `iat` / `exp` | `Epoch` | `1730488200` / `1730490000` | Timestamps de emisión y expiración. |

### 3.3. Cabeceras Contextuales Zero Trust (ABAC)
En peticiones a recursos sensibles o protegidos por políticas ABAC, el frontend debe enviar cabeceras adicionales si corresponde:

* **`X-Target-Sensitivity`**: Nivel de confidencialidad del recurso objetivo:
  * Valores válidos: `PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `RESTRICTED`.
* **`X-Step-Up-Pin-Verified`**: Indicador de re-autenticación por PIN en caliente (`"true"` o `"false"`). Obligatorio para operaciones con `requiresPinReauth = true`.
* **`CF-Connecting-IP`**: Inyectado por el proxy perimetral de Cloudflare con la IP pública del cliente.

---

## 4. Catálogo Detallado de Endpoints REST del IAM

Todos los endpoints retornan y aceptan `application/json;charset=UTF-8`.

### 4.1. Autenticación (`/api/v1/authentication`)

#### A. Fase 1: Emisión de Desafío Criptográfico (Challenge Nonce)
* **Método / Ruta:** `POST /api/v1/authentication/challenges`
* **Acceso:** Público (Sin token).
* **Propósito:** Valida usuario y contraseña. Si son correctos, emite un Nonce criptográfico de un solo uso con validez de 3 minutos (180 segundos).
* **Payload Request:**
  ```json
  {
    "username": "carlos.mendoza",
    "password": "SecureP@ssw0rd2026!"
  }
  ```
* **Respuesta Exitosa (`201 Created`):**
  ```json
  {
    "challengeId": "9a12b34c-5678-4901-8def-1234567890ab",
    "username": "carlos.mendoza",
    "nonce": "a4f891e204b7c9103f8a12d4e567890123456789abcdef0123456789abcdef01",
    "expiresAt": "2026-11-06T00:18:00"
  }
  ```
* **Errores:**
  * `400 Bad Request`: Campos en blanco o formato inválido.
  * `401 Unauthorized`: Usuario no existe, contraseña errónea o cuenta inactiva.

---

#### B. Fase 2: Inicio de Sesión con Criptograma de Hardware y Certificado DNIe 3.0
* **Método / Ruta:** `POST /api/v1/authentication/sign-in`
* **Acceso:** Público (Sin token).
* **Propósito:** Envía el paquete de hardware firmado por el chip del DNIe vía KILLAgent. Ejecuta los 3 filtros de seguridad (Criptograma $\rightarrow$ DNI de Identidad $\rightarrow$ RENIEC OCSP/CRL).
* **Payload Request:**
  ```json
  {
    "nonce": "a4f891e204b7c9103f8a12d4e567890123456789abcdef0123456789abcdef01",
    "signedNonce": "SIGNED_NONCE_a4f891e204b7c9103f8a12d4e567890123456789abcdef0123456789abcdef01",
    "clientCertificatePem": "-----BEGIN CERTIFICATE-----\nMIIF... (Certificado X.509 DNIe 3.0)\n-----END CERTIFICATE-----",
    "wsConnectionId": "ws-killagent-local-9921b"
  }
  ```
* **Respuesta Exitosa (`200 OK`):**
  ```json
  {
    "accountId": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
    "userId": "8b124a90-1234-4c89-9a11-7e551f22bcb1",
    "username": "carlos.mendoza",
    "documentNumber": "47859201",
    "fullName": "Carlos Mendoza Quispe",
    "email": "carlos.mendoza@chasca.ngo",
    "departmentId": 1,
    "businessProfileName": "Human Resources Manager",
    "activeRoles": ["ADMINISTRATOR", "SIGNER"],
    "activePermissions": [
      "ACCOUNTS_CREATE",
      "USERS_READ",
      "USERS_UPDATE",
      "DOCUMENTS_SIGN"
    ],
    "hardwareTokenSessionId": "c1234567-89ab-4cde-f012-3456789abcde",
    "wsConnectionId": "ws-killagent-local-9921b",
    "tokenType": "Bearer",
    "accessToken": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIzZmE4NWY2NC...abc",
    "expiresIn": 1800,
    "lastLogin": "2026-11-06T00:15:00",
    "authenticatedAt": "2026-11-06T00:15:00"
  }
  ```
* **Errores:**
  * `400 Bad Request`: Payload incompleto.
  * `401 Unauthorized`: Criptograma matemático inválido, DNI del certificado no coincide con la cuenta, o certificado revocado/suspendido en RENIEC.

---

### 4.2. Telemetría de Tarjeta Inteligente (`/api/v1/hardware-token-sessions`)

Controla el estado físico del DNIe 3.0 en la ranura del lector. Si no se recibe heartbeat en **120 segundos**, el backend considera la sesión de hardware expirada.

* **Cabecera requerida:** `Authorization: Bearer <accessToken>`

| Método | Endpoint | Permiso / Acceso | Propósito |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/hardware-token-sessions` | `isAuthenticated()` | Apertura explícita de sesión de hardware. Body: `{ accountId, wsConnectionId, isCardInserted }`. |
| `PATCH` | `/api/v1/hardware-token-sessions/{sessionId}` | `isAuthenticated()` | **Heartbeat periódico (cada 30-45s)**. Mantiene la sesión viva renovando `lastHeartbeat`. |
| `DELETE` | `/api/v1/hardware-token-sessions/{sessionId}` | `isAuthenticated()` | **Extracción de tarjeta (Card Removal)**. Se invoca inmediatamente cuando KILLAgent notifica la remoción física del DNIe. Invalida la sesión (`204 No Content`). |
| `GET` | `/api/v1/hardware-token-sessions/by-account/{accountId}` | `isAuthenticated()` | Consulta la sesión de token de hardware activa para la cuenta. |

---

### 4.3. Gestión de Cuentas Institucionales (`/api/v1/accounts`)

* **Cabecera requerida:** `Authorization: Bearer <accessToken>`

#### A. Aprovisionamiento Atómico de Cuenta y Usuario
* **Método / Ruta:** `POST /api/v1/accounts`
* **Permiso requerido:** `accounts:create` (Generalmente Rol `ADMINISTRATOR`).
* **Propósito:** Crea de forma atómica la Cuenta en IAM (`account_id`) y el Colaborador en el Directorio de Usuarios (`user_id`).
* **Payload Request:**
  ```json
  {
    "username": "jperez",
    "documentNumber": "71234567",
    "password": "SecureP@ssw0rd2026!",
    "businessProfileId": 1,
    "firstNames": "Juan Carlos",
    "lastNames": "Pérez Quispe",
    "age": "34",
    "gender": "M",
    "email": "jperez@chasca.ngo",
    "departmentId": 1
  }
  ```
* **Respuesta (`201 Created`):** Retorna `AccountResource` con ambos identificadores (`accountId` y `userId`).

#### B. Consultas de Cuentas
* `GET /api/v1/accounts/{accountId}`: Requiere permiso `accounts:read`.
* `GET /api/v1/accounts/by-document-number/{documentNumber}`: Requiere permiso `accounts:read`.

---

### 4.4. Perfiles de Cargo y Gobernanza (`/api/v1/business-profiles` y `/api/v1/roles`)

* **Cabecera requerida:** `Authorization: Bearer <accessToken>`

| Método | Endpoint | Permiso Requerido | Descripción |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/business-profiles` | `security:manage` | Registra perfil institucional. Body: `{ businessProfileName, description, roleIds: [1, 2] }`. |
| `GET` | `/api/v1/business-profiles` | `security:read` | Lista todos los perfiles de cargo y sus roles asociados. |
| `GET` | `/api/v1/business-profiles/{businessProfileId}` | `security:read` | Detalle del perfil de cargo. |
| `POST` | `/api/v1/roles` | `security:manage` | Crea rol técnico. Body: `{ roleName, roleType, description, permissions: [...] }`. |
| `GET` | `/api/v1/roles` | `security:read` | Lista catálogo de roles técnicos del sistema. |

---

### 4.5. Políticas de Acceso ABAC Zero Trust (`/api/v1/access-policies`)

* **Cabecera requerida:** `Authorization: Bearer <accessToken>`

| Método | Endpoint | Permiso Requerido | Descripción |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/access-policies` | `security:manage` | Define una regla ABAC vinculada a un Rol. Body: `{ roleId, resourceSensitivity, description, requiresPinReauth }`. |
| `GET` | `/api/v1/access-policies/by-role/{roleId}` | `security:read` | Obtiene las políticas ABAC asociadas a un rol técnico. |

---

### 4.6. Privacidad y Derechos ARCO - Ley N.º 29733 (`/api/v1/data-privacy-consents` y `/api/v1/arco-requests`)

* **Cabecera requerida:** `Authorization: Bearer <accessToken>`

#### A. Consentimientos de Tratamiento de Datos
* `POST /api/v1/data-privacy-consents`: Registra consentimiento.
  * Body: `{ "userId": "<UUID>", "consentType": "TERMS_AND_CONDITIONS", "ipAddress": "190.237.10.5" }`.
  * `consentType`: `TERMS_AND_CONDITIONS`, `DATA_PROCESSING_NGO`, `COMMERCIAL_NOTIFICATIONS`.
* `DELETE /api/v1/data-privacy-consents/{consentId}`: Revoca un consentimiento (`204 No Content`).
* `GET /api/v1/data-privacy-consents/by-user/{userId}`: Lista consentimientos del usuario.

#### B. Solicitudes ARCO (Acceso, Rectificación, Cancelación, Oposición)
* `POST /api/v1/arco-requests`: Presenta solicitud formal.
  * Body: `{ "userId": "<UUID>", "requestType": "RECTIFICATION", "requestJustification": "Actualización de apellido materno..." }`.
  * `requestType`: `ACCESS`, `RECTIFICATION`, `CANCELLATION`, `OPPOSITION`.
* `PATCH /api/v1/arco-requests/{requestId}`: Actualiza estado y resolución (Requiere `ADMINISTRATOR` o `AUDITOR`).
  * Body: `{ "newStatus": "RESOLVED", "resolutionNotes": "Datos rectificados conforme a DNIe adjunto." }`.
  * `newStatus`: `RECEIVED`, `IN_REVIEW`, `RESOLVED`, `REJECTED`.
* `GET /api/v1/arco-requests/by-user/{userId}`: Lista solicitudes presentadas por el usuario.

---

## 5. Matriz de Roles (`RoleType`) y Permisos Atómicos (`SystemPermission`)

El frontend debe basar la visibilidad de pantallas y botones en **`activePermissions`** (capacidades atómicas) y el enrutamiento general en **`activeRoles`**:

### 5.1. Macro Roles (`RoleType`)
* `ADMINISTRATOR`: Gestión de infraestructura, cuentas, políticas de seguridad y gobernanza.
* `CREATOR`: Asistentes y personal operativo que proyectan expedientes y borradores (`DRAFT`).
* `REVIEWER`: Coordinadores y revisores técnicos con visado previo (`IN_REVIEW`).
* `SIGNER`: Directores y apoderados legales con firma digital calificada PAdES-LTV (`SIGNED`).
* `AUDITOR`: Oficiales de cumplimiento y control interno con inspección forense de pistas.

### 5.2. Permisos Atómicos de IAM (`recurso:accion`)
* `accounts:create`: Aprovisionamiento de nuevas cuentas y usuarios.
* `accounts:read`: Consulta de cuentas e información de identidad.
* `security:read`: Lectura de roles, perfiles de cargo y políticas de acceso.
* `security:manage`: Creación y modificación de roles, perfiles y políticas ABAC.
* `audit:read`, `audit:verify`, `audit:manage`: Permisos de auditoría y verificación de firmas.

---

## 6. Estructura Estándar de Errores de la API

La API responde siempre con un formato estricto y sanitizado ante cualquier excepción (`ErrorResponseResource`). **Nunca expone stacktraces ni nombres de clases internas:**

```json
{
  "status": 401,
  "userMessage": "El desafío criptográfico (Nonce) ha expirado o ya fue utilizado. Inicie el proceso de acceso nuevamente.",
  "timestamp": "2026-11-06T00:15:30",
  "details": {
    "filter": "FILTER_A_CHALLENGE_RESPONSE",
    "entity": "AuthenticationChallenge"
  }
}
```

### Códigos HTTP Clave para el Frontend
* `400 Bad Request`: Error de validación en los datos ingresados en el formulario.
* `401 Unauthorized`: Credenciales erróneas, token JWT expirado o criptograma DNIe inválido.
* `403 Forbidden`: Privilegios insuficientes según el perfil del usuario.
* `404 Not Found`: Recurso no encontrado.
* `409 Conflict`: Conflicto de estado de negocio (ej. DNI ya registrado).
* `428 Precondition Required`: Se requiere re-autenticación de PIN DNIe en caliente (Step-Up PIN).

---

## 7. Checklist de Implementación para el Equipo de Frontend

- [ ] **Almacenamiento Seguro del Token:** Guardar `accessToken` en memoria o almacenamiento seguro (evitar `localStorage` si hay riesgo XSS; preferir estado de React / Contexto seguro o cookie `HttpOnly` si el esquema de despliegue lo contempla).
- [ ] **Interceptores HTTP (Axios / Fetch):** Inyectar automáticamente `Authorization: Bearer <token>` en todas las peticiones a `/api/v1/**` (excepto `/challenges` y `/sign-in`).
- [ ] **Gestión de Sesión de Hardware (Heartbeat):** Configurar un `setInterval` de 30 a 45 segundos para ejecutar `PATCH /api/v1/hardware-token-sessions/{hardwareTokenSessionId}` mientras la SPA esté activa y el DNIe siga conectado.
- [ ] **Evento de Extracción de Tarjeta (`Card Removed`):** Escuchar el evento WebSocket de `KILLAgent` (`CARD_REMOVED`). Al dispararse:
  1. Invocar `DELETE /api/v1/hardware-token-sessions/{hardwareTokenSessionId}`.
  2. Limpiar el token JWT y redirigir al usuario a la pantalla de bloqueo o login.
- [ ] **Manejo del Error 401 (Token Expirado):** Al recibir un `401 Unauthorized` en cualquier petición protegida, redirigir inmediatamente al login en 2 fases.
- [ ] **Manejo del Error 428 (Step-Up PIN):** Si la API responde `428 Precondition Required`, disparar el diálogo modal pidiendo PIN al usuario a través del `KILLAgent`, obtener la firma de confirmación y reenviar la petición con `X-Step-Up-Pin-Verified: true`.

