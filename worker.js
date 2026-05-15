const SESSION_COOKIE = "cbn_session";
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 7;
const MAX_ATTACHMENTS = 4;
const MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024;
const VERIFICATION_CODE_TTL_MS = 1000 * 60 * 15;
const CLOSED_TICKET_RETENTION_MS = 1000 * 60 * 60 * 24 * 30;
const DB_KEY = "cyberbot-nexus-db";
const DEFAULT_DB = {
  users: [],
  sessions: [],
  verificationRequests: [],
  tickets: [],
  attendance: []
};
const encoder = new TextEncoder();

export default {
  async fetch(request, env, ctx) {
    try {
      const url = new URL(request.url);

      if (url.pathname.startsWith("/api/")) {
        return withSecurityHeaders(await handleApi(request, env, url));
      }

      if (url.pathname.startsWith("/uploads/")) {
        return withSecurityHeaders(await serveUpload(env, url.pathname));
      }

      if (url.pathname === "/staff.html") {
        const db = await readDb(env);
        const session = await getSession(db, parseCookies(request.headers.get("Cookie") || "")[SESSION_COOKIE]);
        const user = session ? findUser(db, session.userId) : null;
        if (!user || !user.active || !isStaffUser(user)) {
          return withSecurityHeaders(redirect("/#portal"));
        }
      }

      return withSecurityHeaders(await env.ASSETS.fetch(request));
    } catch (error) {
      console.error(error);
      return withSecurityHeaders(jsonResponse(500, { error: "Internal server error." }));
    }
  }
};

async function handleApi(request, env, url) {
  const db = await readDb(env);
  await pruneExpiredVerificationRequests(env, db);
  await pruneClosedTickets(env, db);

  const method = request.method || "GET";
  const cookies = parseCookies(request.headers.get("Cookie") || "");
  const session = await getSession(db, cookies[SESSION_COOKIE], env);
  const body = await readBody(request);

  if (method === "GET" && url.pathname === "/api/bootstrap") {
    const founderExists = db.users.some((user) => user.role === "founder");
    const payload = session ? buildSessionPayload(db, session.userId) : { user: null, csrfToken: null };
      return jsonResponse(200, {
        appName: "CyberBot Nexus",
        setupRequired: !founderExists,
        emailVerificationEnabled: isEmailVerificationConfigured(env),
        cashAppUrl: env.CASHAPP_URL || "https://cash.app/$DallesK1n",
        ...payload
      });
  }

  if (method === "GET" && url.pathname === "/api/plans") {
    return jsonResponse(200, { plans: getPlans() });
  }

  if (method === "POST" && url.pathname === "/api/setup") {
    if (db.users.some((user) => user.role === "founder")) {
      return jsonResponse(409, { error: "Setup is already complete." });
    }

    const email = normalizeEmail(body.email);
    const displayName = sanitizeText(body.displayName, 60);
    const password = String(body.password || "");
    if (!email || !displayName || password.length < 8) {
      return jsonResponse(400, {
        error: "Founder name, valid email, and an 8+ character password are required."
      });
    }

    const founder = await createUser({
      email,
      displayName,
      password,
      role: "founder",
      authProvider: "local"
    });
    db.users.push(founder);
    const newSession = await createSession(founder.id, env);
    db.sessions.push(newSession);
    await writeDb(env, db);
    return withCookie(jsonResponse(201, buildSessionPayload(db, founder.id)), newSession.token);
  }

  if (method === "POST" && url.pathname === "/api/login") {
    const email = normalizeEmail(body.email);
    const password = String(body.password || "");
    const user = db.users.find((entry) => entry.email === email);
    if (!user || !(await verifyPassword(password, user.password))) {
      return jsonResponse(401, { error: "Invalid email or password." });
    }
    if (!user.active) {
      return jsonResponse(403, { error: "This account has been disabled." });
    }

    const newSession = await createSession(user.id, env);
    db.sessions = db.sessions.filter((entry) => entry.userId !== user.id);
    db.sessions.push(newSession);
    await writeDb(env, db);
    return withCookie(jsonResponse(200, buildSessionPayload(db, user.id)), newSession.token);
  }

  if (method === "POST" && url.pathname === "/api/register/start") {
    const email = normalizeEmail(body.email);
    const displayName = sanitizeText(body.displayName, 60);
    const password = String(body.password || "");

    if (!email || !displayName || password.length < 8) {
      return jsonResponse(400, {
        error: "Name, valid email, and an 8+ character password are required."
      });
    }
    if (db.users.some((user) => user.email === email)) {
      return jsonResponse(409, { error: "That email is already in use." });
    }

    if (!isEmailVerificationConfigured(env)) {
      const user = await createUser({
        email,
        displayName,
        password,
        role: "client",
        authProvider: "local"
      });
      db.users.push(user);
      const newSession = await createSession(user.id, env);
      db.sessions.push(newSession);
      await writeDb(env, db);
      return withCookie(
        jsonResponse(201, {
          message: "Email verification is not configured, so the account was created directly.",
          ...buildSessionPayload(db, user.id)
        }),
        newSession.token
      );
    }

    const code = createVerificationCode();
    const passwordHash = await hashPassword(password);
    db.verificationRequests = db.verificationRequests.filter((entry) => entry.email !== email);
    db.verificationRequests.push({
      id: createId("verify"),
      email,
      displayName,
      passwordHash,
      codeHash: await hashVerificationCode(code),
      createdAt: nowIso(),
      expiresAt: Date.now() + VERIFICATION_CODE_TTL_MS
    });
    await writeDb(env, db);
    await sendVerificationCodeEmail(env, email, displayName, code);
    return jsonResponse(200, {
      ok: true,
      message: env.EMAIL_DEV_MODE === "true"
        ? `Verification code generated. Dev mode is on, so the code was logged on the server for ${email}.`
        : "Verification code sent. Check your email and enter the code to finish account creation."
    });
  }

  if (method === "POST" && url.pathname === "/api/register/verify") {
    const email = normalizeEmail(body.email);
    const code = String(body.code || "").trim();
    const pending = db.verificationRequests.find((entry) => entry.email === email);
    if (!pending || pending.expiresAt < Date.now()) {
      return jsonResponse(400, { error: "Verification code expired or not found. Request a new code." });
    }
    if ((await hashVerificationCode(code)) !== pending.codeHash) {
      return jsonResponse(401, { error: "Invalid verification code." });
    }

    const user = await createUser({
      email: pending.email,
      displayName: pending.displayName,
      passwordHash: pending.passwordHash,
      role: "client",
      authProvider: "local"
    });
    db.users.push(user);
    db.verificationRequests = db.verificationRequests.filter((entry) => entry.email !== email);
    const newSession = await createSession(user.id, env);
    db.sessions.push(newSession);
    await writeDb(env, db);
    return withCookie(jsonResponse(201, buildSessionPayload(db, user.id)), newSession.token);
  }

  if (method === "POST" && url.pathname === "/api/logout") {
    if (session) {
      db.sessions = db.sessions.filter((entry) => entry.token !== session.token);
      await writeDb(env, db);
    }
    return clearCookie(jsonResponse(200, { ok: true }));
  }

  if (!session) {
    return jsonResponse(401, { error: "You must be logged in." });
  }

  const currentUser = findUser(db, session.userId);
  if (!currentUser || !currentUser.active) {
    return clearCookie(jsonResponse(401, { error: "Session expired." }));
  }

  if (method !== "GET") {
    validateCsrfOrThrow(session, request);
  }

  if (method === "GET" && url.pathname === "/api/me") {
    return jsonResponse(200, buildSessionPayload(db, currentUser.id));
  }

  if (method === "POST" && url.pathname === "/api/users") {
    requireRole(currentUser, ["founder", "co-founder"]);
    const role = sanitizeRole(body.role);
    const email = normalizeEmail(body.email);
    const displayName = sanitizeText(body.displayName, 60);
    const password = String(body.password || "");

    if (!["co-founder", "admin", "manager", "support", "security", "client"].includes(role)) {
      return jsonResponse(400, { error: "Role must be co-founder, admin, manager, support, security, or client." });
    }
    if (!email || !displayName || password.length < 8) {
      return jsonResponse(400, { error: "Name, valid email, and an 8+ character password are required." });
    }
    if (db.users.some((user) => user.email === email)) {
      return jsonResponse(409, { error: "That email is already in use." });
    }

    const user = await createUser({ email, displayName, password, role });
    db.users.push(user);
    await writeDb(env, db);
    return jsonResponse(201, { user: serializeUser(user), message: "Account created." });
  }

  if (method === "PATCH" && url.pathname.startsWith("/api/users/")) {
    requireRole(currentUser, ["founder", "co-founder"]);
    const userId = url.pathname.split("/").pop();
    const target = db.users.find((user) => user.id === userId);
    if (!target) {
      return jsonResponse(404, { error: "User not found." });
    }
    if (["founder", "co-founder"].includes(target.role) && target.id !== currentUser.id && currentUser.role !== "founder") {
      return jsonResponse(403, { error: "Only the founder can manage founder or co-founder accounts." });
    }
    if (typeof body.active === "boolean") {
      target.active = body.active;
    }
    if (body.displayName) {
      target.displayName = sanitizeText(body.displayName, 60) || target.displayName;
    }
    if (body.role) {
      const nextRole = sanitizeRole(body.role);
      if (["co-founder", "admin", "manager", "support", "security", "client"].includes(nextRole)) {
        target.role = nextRole;
      }
    }
    await writeDb(env, db);
    return jsonResponse(200, { user: serializeUser(target) });
  }

  if (method === "GET" && url.pathname === "/api/team") {
    requireRole(currentUser, ["founder", "co-founder", "manager"]);
    return jsonResponse(200, {
      users: db.users
        .filter((user) => ["founder", "co-founder", "admin", "manager", "support", "security"].includes(user.role))
        .map((user) => ({ ...serializeUser(user), activeShift: getActiveShift(db, user.id) }))
    });
  }

  if (method === "POST" && url.pathname === "/api/attendance/clock-in") {
    requireRole(currentUser, ["founder", "co-founder", "admin", "manager", "support"]);
    const activeShift = getActiveShift(db, currentUser.id);
    if (activeShift) return jsonResponse(409, { error: "You are already clocked in." });
    const shift = {
      id: createId("shift"),
      userId: currentUser.id,
      status: "clocked_in",
      startedAt: nowIso(),
      endedAt: null,
      breakStartedAt: null,
      breakMinutes: 0
    };
    db.attendance.push(shift);
    await writeDb(env, db);
    return jsonResponse(201, { shift });
  }

  if (method === "POST" && url.pathname === "/api/attendance/break-start") {
    requireRole(currentUser, ["founder", "co-founder", "admin", "manager", "support"]);
    const shift = getActiveShift(db, currentUser.id);
    if (!shift) return jsonResponse(409, { error: "You must clock in first." });
    if (shift.breakStartedAt) return jsonResponse(409, { error: "Break already started." });
    shift.status = "on_break";
    shift.breakStartedAt = nowIso();
    await writeDb(env, db);
    return jsonResponse(200, { shift });
  }

  if (method === "POST" && url.pathname === "/api/attendance/break-end") {
    requireRole(currentUser, ["founder", "co-founder", "admin", "manager", "support"]);
    const shift = getActiveShift(db, currentUser.id);
    if (!shift || !shift.breakStartedAt) return jsonResponse(409, { error: "No active break found." });
    shift.breakMinutes += minutesBetween(shift.breakStartedAt, nowIso());
    shift.breakStartedAt = null;
    shift.status = "clocked_in";
    await writeDb(env, db);
    return jsonResponse(200, { shift });
  }

  if (method === "POST" && url.pathname === "/api/attendance/clock-out") {
    requireRole(currentUser, ["founder", "co-founder", "admin", "manager", "support"]);
    const shift = getActiveShift(db, currentUser.id);
    if (!shift) return jsonResponse(409, { error: "You are not clocked in." });
    finishShift(shift);
    await writeDb(env, db);
    return jsonResponse(200, { shift });
  }

  if (method === "POST" && url.pathname.startsWith("/api/attendance/force-clock-out/")) {
    requireRole(currentUser, ["founder", "co-founder", "manager"]);
    const userId = url.pathname.split("/").pop();
    const target = db.users.find((user) => user.id === userId);
    if (!target) return jsonResponse(404, { error: "User not found." });
    if (currentUser.role === "manager" && target.role !== "admin") {
      return jsonResponse(403, { error: "Managers can only clock out admin accounts." });
    }
    const shift = getActiveShift(db, userId);
    if (!shift) return jsonResponse(404, { error: "That user is not clocked in." });
    finishShift(shift);
    await writeDb(env, db);
    return jsonResponse(200, { shift });
  }

  if (method === "GET" && url.pathname === "/api/attendance") {
    requireRole(currentUser, ["founder", "co-founder", "admin", "manager", "support"]);
    const own = db.attendance.filter((shift) => shift.userId === currentUser.id).slice(-20).reverse();
    const active = ["founder", "co-founder", "manager"].includes(currentUser.role)
      ? db.attendance.filter((shift) => !shift.endedAt).map((shift) => ({ ...shift, user: serializeUser(findUser(db, shift.userId)) }))
      : [];
    return jsonResponse(200, { own, active });
  }

  if (method === "GET" && url.pathname === "/api/tickets") {
    const tickets = db.tickets.filter((ticket) => canViewTicket(currentUser, ticket)).map((ticket) => decorateTicket(db, ticket));
    return jsonResponse(200, { tickets: tickets.reverse() });
  }

  if (method === "POST" && url.pathname === "/api/tickets") {
    const subject = sanitizeText(body.subject, 80);
    const plan = sanitizeText(body.plan, 30);
    const message = sanitizeText(body.message, 1200);
    const attachments = await saveIncomingAttachments(env, body.attachments, currentUser.id);
    if (!subject || (!message && !attachments.length)) {
      return jsonResponse(400, { error: "Subject and a message or attachment are required." });
    }
    const ticket = {
      id: createId("ticket"),
      ownerUserId: currentUser.id,
      subject,
      plan: plan || "Custom",
      status: "open",
      createdAt: nowIso(),
      updatedAt: nowIso(),
      closedAt: null,
      assignedUserId: null,
      messages: [
        {
          id: createId("msg"),
          authorUserId: currentUser.id,
          body: message,
          createdAt: nowIso(),
          attachments
        }
      ]
    };
    db.tickets.push(ticket);
    await writeDb(env, db);
    return jsonResponse(201, { ticket: decorateTicket(db, ticket) });
  }

  if (method === "POST" && /^\/api\/tickets\/[^/]+\/reply$/.test(url.pathname)) {
    const ticketId = url.pathname.split("/")[3];
    const ticket = db.tickets.find((entry) => entry.id === ticketId);
    if (!ticket || !canViewTicket(currentUser, ticket)) {
      return jsonResponse(404, { error: "Ticket not found." });
    }
    const message = sanitizeText(body.message, 1200);
    const attachments = await saveIncomingAttachments(env, body.attachments, currentUser.id);
    if (!message && !attachments.length) {
      return jsonResponse(400, { error: "Message or attachment is required." });
    }
    if (["manager", "security"].includes(currentUser.role)) {
      return jsonResponse(403, { error: "This role does not have ticket reply access." });
    }
    ticket.messages.push({
      id: createId("msg"),
      authorUserId: currentUser.id,
      body: message,
      createdAt: nowIso(),
      attachments
    });
    ticket.updatedAt = nowIso();
    await writeDb(env, db);
    return jsonResponse(201, { ticket: decorateTicket(db, ticket) });
  }

  if (method === "PATCH" && /^\/api\/tickets\/[^/]+$/.test(url.pathname)) {
    const ticketId = url.pathname.split("/")[3];
    const ticket = db.tickets.find((entry) => entry.id === ticketId);
    if (!ticket || !canViewTicket(currentUser, ticket)) {
      return jsonResponse(404, { error: "Ticket not found." });
    }
    if (!["founder", "co-founder", "admin", "support"].includes(currentUser.role)) {
      return jsonResponse(403, { error: "Only founder, co-founder, admin, and support can manage ticket state." });
    }
    if (body.status && ["open", "in_progress", "closed"].includes(body.status)) {
      ticket.status = body.status;
      ticket.closedAt = body.status === "closed" ? nowIso() : null;
    }
    if (body.assignTo === "me") {
      ticket.assignedUserId = currentUser.id;
    }
    ticket.updatedAt = nowIso();
    await writeDb(env, db);
    return jsonResponse(200, { ticket: decorateTicket(db, ticket) });
  }

  if (method === "GET" && url.pathname === "/api/owner/overview") {
    requireRole(currentUser, ["founder", "co-founder"]);
    const openTickets = db.tickets.filter((ticket) => ticket.status !== "closed").length;
    const activeShifts = db.attendance.filter((shift) => !shift.endedAt).length;
    return jsonResponse(200, {
      stats: {
        totalUsers: db.users.length,
        totalClients: db.users.filter((user) => user.role === "client").length,
        totalStaff: db.users.filter((user) => user.role !== "client").length,
        openTickets,
        activeShifts
      },
      users: db.users.map(serializeUser),
      tickets: db.tickets.map((ticket) => decorateTicket(db, ticket)).reverse(),
      attendance: db.attendance.slice(-30).reverse().map((shift) => ({ ...shift, user: serializeUser(findUser(db, shift.userId)) }))
    });
  }

  return jsonResponse(404, { error: "Not found." });
}

async function serveUpload(env, pathname) {
  const key = pathname.replace(/^\/uploads\//, "");
  const object = await env.UPLOADS_BUCKET.get(key);
  if (!object) {
    return new Response("Not found", { status: 404 });
  }
  const headers = new Headers();
  if (object.httpMetadata?.contentType) headers.set("Content-Type", object.httpMetadata.contentType);
  return new Response(object.body, { status: 200, headers });
}

async function readBody(request) {
  if (request.method === "GET" || request.method === "HEAD") return {};
  const text = await request.text();
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch {
    throw new Error("Invalid JSON body.");
  }
}

async function readDb(env) {
  const source = await env.APP_DB.get(DB_KEY);
  const db = source ? JSON.parse(source) : structuredClone(DEFAULT_DB);
  db.users ||= [];
  db.sessions ||= [];
  db.verificationRequests ||= [];
  db.tickets ||= [];
  db.attendance ||= [];
  return db;
}

async function writeDb(env, db) {
  await env.APP_DB.put(DB_KEY, JSON.stringify(db));
}

function buildSessionPayload(db, userId) {
  const user = findUser(db, userId);
  const session = db.sessions.find((entry) => entry.userId === userId);
  return {
    user: serializeUser(user),
    csrfToken: session ? session.csrfToken : null
  };
}

async function createUser({ email, displayName, password, passwordHash, role, authProvider = "local" }) {
  return {
    id: createId("user"),
    email,
    displayName,
    role,
    active: true,
    createdAt: nowIso(),
    password: passwordHash || (password ? await hashPassword(password) : null),
    authProvider
  };
}

function serializeUser(user) {
  if (!user) return null;
  return {
    id: user.id,
    email: user.email,
    displayName: user.displayName,
    role: user.role,
    active: user.active,
    createdAt: user.createdAt
  };
}

function decorateTicket(db, ticket) {
  return {
    ...ticket,
    closedAt: ticket.closedAt || null,
    owner: serializeUser(findUser(db, ticket.ownerUserId)),
    assignedUser: serializeUser(findUser(db, ticket.assignedUserId)),
    messages: (ticket.messages || []).map((message) => ({
      ...message,
      attachments: Array.isArray(message.attachments) ? message.attachments : [],
      author: serializeUser(findUser(db, message.authorUserId))
    }))
  };
}

async function createSession(userId, env) {
  const raw = createId("session");
  return {
    token: await signToken(raw, env),
    userId,
    csrfToken: randomHex(18),
    expiresAt: Date.now() + SESSION_TTL_MS
  };
}

async function getSession(db, token) {
  if (!token) return null;
  const session = db.sessions.find((entry) => entry.token === token);
  if (!session || session.expiresAt < Date.now()) return null;
  return session;
}

async function signToken(value, env) {
  const signature = await hmacSha256Hex(env.SESSION_SECRET || "replace-this-session-secret-in-production", value);
  return `${value}.${signature}`;
}

async function hashPassword(password) {
  const salt = randomHex(16);
  const iterations = 120000;
  const hash = await pbkdf2Hex(password, salt, iterations, 32);
  return `${salt}:${iterations}:${hash}`;
}

async function verifyPassword(password, stored) {
  const [salt, iterations, hash] = String(stored || "").split(":");
  if (!salt || !iterations || !hash) return false;
  const attempt = await pbkdf2Hex(password, salt, Number(iterations), 32);
  return attempt === hash;
}

function findUser(db, userId) {
  return db.users.find((user) => user.id === userId) || null;
}

function getActiveShift(db, userId) {
  return db.attendance.find((shift) => shift.userId === userId && !shift.endedAt) || null;
}

function finishShift(shift) {
  if (shift.breakStartedAt) {
    shift.breakMinutes += minutesBetween(shift.breakStartedAt, nowIso());
    shift.breakStartedAt = null;
  }
  shift.endedAt = nowIso();
  shift.status = "clocked_out";
}

function canViewTicket(user, ticket) {
  return ["founder", "co-founder", "admin", "support", "security"].includes(user.role) || ticket.ownerUserId === user.id;
}

function isStaffUser(user) {
  return ["founder", "co-founder", "admin", "manager", "support", "security"].includes(user?.role);
}

function requireRole(user, roles) {
  if (!roles.includes(user.role)) {
    const error = new Error("Forbidden");
    error.statusCode = 403;
    throw error;
  }
}

function validateCsrfOrThrow(session, request) {
  const token = request.headers.get("X-CSRF-Token");
  if (token !== session.csrfToken) {
    const error = new Error("Invalid CSRF token.");
    error.statusCode = 403;
    throw error;
  }
}

function parseCookies(cookieHeader) {
  return cookieHeader
    .split(";")
    .map((part) => part.trim())
    .filter(Boolean)
    .reduce((cookies, pair) => {
      const index = pair.indexOf("=");
      cookies[pair.slice(0, index)] = decodeURIComponent(pair.slice(index + 1));
      return cookies;
    }, {});
}

function sanitizeText(value, maxLength) {
  return String(value || "").replace(/\s+/g, " ").trim().slice(0, maxLength);
}

async function saveIncomingAttachments(env, incomingAttachments, userId) {
  if (!incomingAttachments) return [];
  if (!Array.isArray(incomingAttachments)) {
    throw withStatus("Attachments must be an array.", 400);
  }
  if (incomingAttachments.length > MAX_ATTACHMENTS) {
    throw withStatus(`You can upload up to ${MAX_ATTACHMENTS} attachments per message.`, 400);
  }
  return Promise.all(incomingAttachments.map((attachment) => saveAttachment(env, attachment, userId)));
}

async function saveAttachment(env, attachment, userId) {
  const name = sanitizeAttachmentName(attachment?.name || "upload");
  const dataUrl = String(attachment?.dataUrl || "");
  const type = String(attachment?.type || "").toLowerCase();
  const match = dataUrl.match(/^data:([^;]+);base64,(.+)$/);
  if (!match) throw withStatus("Invalid attachment format.", 400);
  const mimeType = match[1].toLowerCase();
  const allowedMimeTypes = {
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/webp": ".webp",
    "image/gif": ".gif",
    "application/pdf": ".pdf",
    "text/plain": ".txt",
    "application/json": ".json"
  };
  const ext = allowedMimeTypes[mimeType];
  if (!ext) throw withStatus("Only images, PDF, TXT, and JSON attachments are allowed.", 400);
  const bytes = base64ToBytes(match[2]);
  if (!bytes.length || bytes.length > MAX_ATTACHMENT_BYTES) {
    throw withStatus("Attachment is empty or exceeds the 5 MB limit.", 400);
  }
  const key = `${createId(`file_${userId}`)}${ext}`;
  await env.UPLOADS_BUCKET.put(key, bytes, { httpMetadata: { contentType: mimeType } });
  return {
    id: createId("attachment"),
    name,
    type: type || mimeType,
    mimeType,
    size: bytes.length,
    url: `/uploads/${key}`
  };
}

function sanitizeAttachmentName(value) {
  return String(value || "upload").replace(/[^a-zA-Z0-9._ -]/g, "").trim().slice(0, 80) || "upload";
}

async function pruneExpiredVerificationRequests(env, db) {
  const next = db.verificationRequests.filter((entry) => entry.expiresAt > Date.now());
  if (next.length !== db.verificationRequests.length) {
    db.verificationRequests = next;
    await writeDb(env, db);
  }
}

async function pruneClosedTickets(env, db) {
  const cutoff = Date.now() - CLOSED_TICKET_RETENTION_MS;
  const kept = [];
  let changed = false;
  for (const ticket of db.tickets) {
    const closedAtMs = ticket.closedAt ? new Date(ticket.closedAt).getTime() : 0;
    if (ticket.status === "closed" && closedAtMs && closedAtMs < cutoff) {
      await deleteTicketAttachments(env, ticket);
      changed = true;
      continue;
    }
    kept.push(ticket);
  }
  if (changed) {
    db.tickets = kept;
    await writeDb(env, db);
  }
}

async function deleteTicketAttachments(env, ticket) {
  const keys = [];
  for (const message of ticket.messages || []) {
    for (const attachment of message.attachments || []) {
      if (attachment?.url?.startsWith("/uploads/")) {
        keys.push(attachment.url.replace("/uploads/", ""));
      }
    }
  }
  if (keys.length) {
    await env.UPLOADS_BUCKET.delete(keys);
  }
}

function sanitizeRole(value) {
  return String(value || "").trim().toLowerCase();
}

function normalizeEmail(value) {
  const email = String(value || "").trim().toLowerCase();
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ? email : "";
}

function createId(prefix) {
  return `${prefix}_${randomHex(8)}`;
}

function createVerificationCode() {
  return String(Math.floor(100000 + Math.random() * 900000));
}

async function hashVerificationCode(code) {
  return sha256Hex(String(code));
}

function isEmailVerificationConfigured(env) {
  return Boolean((env.RESEND_API_KEY && env.EMAIL_FROM) || env.EMAIL_DEV_MODE === "true");
}

async function sendVerificationCodeEmail(env, email, displayName, code) {
  if (env.EMAIL_DEV_MODE === "true") {
    console.log(`[CyberBot Nexus] Verification code for ${email} (${displayName}): ${code}`);
    return;
  }
  if (!env.RESEND_API_KEY || !env.EMAIL_FROM) {
    throw withStatus("Email verification is not configured on the server.", 500);
  }
  const response = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.RESEND_API_KEY}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      from: env.EMAIL_FROM,
      to: [email],
      subject: "Your CyberBot Nexus verification code",
      html: `
        <div style="font-family:Segoe UI,Arial,sans-serif;padding:24px;background:#07111a;color:#edf5ff">
          <h2 style="margin:0 0 12px">CyberBot Nexus verification</h2>
          <p style="margin:0 0 16px">Hi ${escapeHtmlForEmail(displayName)}, use this code to finish creating your account:</p>
          <div style="font-size:32px;font-weight:700;letter-spacing:8px;margin:12px 0 18px;color:#58f3d0">${code}</div>
          <p style="margin:0;color:#97abc2">This code expires in 15 minutes.</p>
        </div>
      `
    })
  });
  if (!response.ok) {
    const payload = await response.text().catch(() => "");
    throw withStatus(`Failed to send verification email.${payload ? ` ${payload}` : ""}`, 500);
  }
}

function getPlans() {
  return [
    { id: "starter", name: "Starter", monthlyPrice: "$3 / Month", yearlyPrice: "$30 / Year", blurb: "Ideal for personal or small servers", features: ["Basic bot setup", "Essential commands", "Standard support"] },
    { id: "growth", name: "Growth", monthlyPrice: "$10 / Month", yearlyPrice: "$100 / Year", blurb: "Best for growing communities", features: ["Advanced commands", "Auto moderation", "Basic economy system", "Priority setup"] },
    { id: "pro", name: "Pro", monthlyPrice: "$15 / Month", yearlyPrice: "$150 / Year", blurb: "Built for active communities", features: ["Custom commands", "Ticket system", "Auto roles", "Economy system", "Priority support"] },
    { id: "elite", name: "Elite", monthlyPrice: "$25 / Month", yearlyPrice: "$250 / Year", blurb: "Maximum performance package", features: ["Everything in Pro", "Advanced automation systems", "Full customization", "Faster updates", "Premium support"] }
  ];
}

function nowIso() {
  return new Date().toISOString();
}

function minutesBetween(startIso, endIso) {
  const ms = new Date(endIso).getTime() - new Date(startIso).getTime();
  return Math.max(0, Math.round(ms / 60000));
}

function withStatus(message, statusCode) {
  const error = new Error(message);
  error.statusCode = statusCode;
  return error;
}

function jsonResponse(status, payload) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" }
  });
}

function withCookie(response, token) {
  const headers = new Headers(response.headers);
  headers.append("Set-Cookie", `${SESSION_COOKIE}=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Strict; Max-Age=${SESSION_TTL_MS / 1000}`);
  return new Response(response.body, { status: response.status, headers });
}

function clearCookie(response) {
  const headers = new Headers(response.headers);
  headers.append("Set-Cookie", `${SESSION_COOKIE}=; HttpOnly; Path=/; SameSite=Strict; Max-Age=0`);
  return new Response(response.body, { status: response.status, headers });
}

function redirect(location) {
  return new Response(null, { status: 302, headers: { Location: location } });
}

function withSecurityHeaders(response) {
  const headers = new Headers(response.headers);
  headers.set("X-Frame-Options", "DENY");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  headers.set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
  return new Response(response.body, { status: response.status, headers });
}

async function sha256Hex(value) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return bytesToHex(new Uint8Array(digest));
}

async function hmacSha256Hex(secret, value) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(value));
  return bytesToHex(new Uint8Array(signature));
}

async function pbkdf2Hex(password, salt, iterations, length) {
  const keyMaterial = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: encoder.encode(salt), iterations, hash: "SHA-256" }, keyMaterial, length * 8);
  return bytesToHex(new Uint8Array(bits));
}

function randomHex(byteLength) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

function bytesToHex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function base64ToBytes(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function escapeHtmlForEmail(value) {
  return String(value || "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}
