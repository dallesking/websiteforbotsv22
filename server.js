const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, "public");
const DATA_DIR = path.join(ROOT, "data");
const DB_PATH = path.join(DATA_DIR, "db.json");
const UPLOADS_DIR = path.join(DATA_DIR, "uploads");
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "0.0.0.0";
const APP_URL = process.env.APP_URL || `http://localhost:${PORT}`;
const SESSION_COOKIE = "cbn_session";
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 7;
const SESSION_SECRET =
  process.env.SESSION_SECRET || "replace-this-session-secret-in-production";
const CASHAPP_URL = process.env.CASHAPP_URL || "https://cash.app/$DallesK1n";
const DISCORD_INVITE_URL = process.env.DISCORD_INVITE_URL || "https://discord.gg/gMyw69D4v6";
const DISCORD_CLIENT_ID = process.env.DISCORD_CLIENT_ID || "";
const DISCORD_CLIENT_SECRET = process.env.DISCORD_CLIENT_SECRET || "";
const DISCORD_REDIRECT_URI = process.env.DISCORD_REDIRECT_URI || `${APP_URL}/auth/discord/callback`;
const DISCORD_GUILD_ID = process.env.DISCORD_GUILD_ID || "";
const DISCORD_REQUIRED_ROLE_ID = process.env.DISCORD_REQUIRED_ROLE_ID || "";
const DISCORD_REQUIRED_ROLE_NAME = process.env.DISCORD_REQUIRED_ROLE_NAME || "Required role";
const DISCORD_BOT_TOKEN = process.env.DISCORD_BOT_TOKEN || "";
const RESEND_API_KEY = process.env.RESEND_API_KEY || "";
const EMAIL_FROM = process.env.EMAIL_FROM || "";
const EMAIL_DEV_MODE = String(process.env.EMAIL_DEV_MODE || "").toLowerCase() === "true";
const MAX_ATTACHMENTS = 4;
const MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024;
const VERIFICATION_CODE_TTL_MS = 1000 * 60 * 15;
const CLOSED_TICKET_RETENTION_MS = 1000 * 60 * 60 * 24 * 30;

ensureDirectory(DATA_DIR);
ensureDirectory(UPLOADS_DIR);
ensureDatabase();

const server = http.createServer(async (req, res) => {
  try {
    applySecurityHeaders(res);
    const url = new URL(req.url, `http://${req.headers.host}`);

    if (req.method === "GET" && url.pathname === "/auth/discord") {
      await handleDiscordAuthStart(res);
      return;
    }

    if (req.method === "GET" && url.pathname === "/auth/discord/callback") {
      await handleDiscordAuthCallback(res, url);
      return;
    }

    if (url.pathname.startsWith("/api/")) {
      await handleApi(req, res, url);
      return;
    }

    await serveStatic(req, res, url.pathname);
  } catch (error) {
    console.error(error);
    sendJson(res, 500, { error: "Internal server error." });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`CyberBot Nexus running at http://${HOST}:${PORT}`);
});

async function handleApi(req, res, url) {
  try {
    const method = req.method || "GET";
    const db = readDb();
    pruneExpiredVerificationRequests(db);
    pruneClosedTickets(db);
    const cookies = parseCookies(req.headers.cookie || "");
    const session = getSession(db, cookies[SESSION_COOKIE]);
    const body = await readBody(req);

    if (method === "GET" && url.pathname === "/api/bootstrap") {
      const founderExists = db.users.some((user) => user.role === "founder");
      const payload = session
        ? buildSessionPayload(db, session.userId)
        : { user: null, csrfToken: null };
      return sendJson(res, 200, {
        appName: "CyberBot Nexus",
        setupRequired: !founderExists,
        discordAuthEnabled: isDiscordAuthConfigured(),
        emailVerificationEnabled: isEmailVerificationConfigured(),
        discordInviteUrl: DISCORD_INVITE_URL,
        cashAppUrl: CASHAPP_URL,
        requiredRoleName: DISCORD_REQUIRED_ROLE_NAME,
        ...payload
      });
    }

    if (method === "GET" && url.pathname === "/api/plans") {
      return sendJson(res, 200, { plans: getPlans() });
    }

    if (method === "POST" && url.pathname === "/api/setup") {
      if (db.users.some((user) => user.role === "founder")) {
        return sendJson(res, 409, { error: "Setup is already complete." });
      }

      const email = normalizeEmail(body.email);
      const displayName = sanitizeText(body.displayName, 60);
      const password = String(body.password || "");

      if (!email || !displayName || password.length < 8) {
        return sendJson(res, 400, {
          error: "Founder name, valid email, and an 8+ character password are required."
        });
      }

      const founder = createUser({
        email,
        displayName,
        password,
        role: "founder",
        authProvider: "local"
      });
      db.users.push(founder);
      const newSession = createSession(founder.id);
      db.sessions.push(newSession);
      writeDb(db);
      setSessionCookie(res, newSession.token);
      return sendJson(res, 201, buildSessionPayload(db, founder.id));
    }

    if (method === "POST" && url.pathname === "/api/login") {
      const email = normalizeEmail(body.email);
      const password = String(body.password || "");
      const user = db.users.find((entry) => entry.email === email);

      if (!user || !verifyPassword(password, user.password)) {
        return sendJson(res, 401, { error: "Invalid email or password." });
      }

      if (!user.active) {
        return sendJson(res, 403, { error: "This account has been disabled." });
      }

      const newSession = createSession(user.id);
      db.sessions = db.sessions.filter((entry) => entry.userId !== user.id);
      db.sessions.push(newSession);
      writeDb(db);
      setSessionCookie(res, newSession.token);
      return sendJson(res, 200, buildSessionPayload(db, user.id));
    }

    if (method === "POST" && url.pathname === "/api/register/start") {
      const email = normalizeEmail(body.email);
      const displayName = sanitizeText(body.displayName, 60);
      const password = String(body.password || "");

      if (!email || !displayName || password.length < 8) {
        return sendJson(res, 400, {
          error: "Name, valid email, and an 8+ character password are required."
        });
      }

      if (db.users.some((user) => user.email === email)) {
        return sendJson(res, 409, { error: "That email is already in use." });
      }

      if (!isEmailVerificationConfigured()) {
        const user = createUser({
          email,
          displayName,
          password,
          role: "client",
          authProvider: "local"
        });
        db.users.push(user);
        const newSession = createSession(user.id);
        db.sessions.push(newSession);
        writeDb(db);
        setSessionCookie(res, newSession.token);
        return sendJson(res, 201, {
          message: "Email verification is not configured, so the account was created directly.",
          ...buildSessionPayload(db, user.id)
        });
      }

      const code = createVerificationCode();
      const existing = db.verificationRequests.filter((entry) => entry.email !== email);
      db.verificationRequests = [
        ...existing,
        {
          id: createId("verify"),
          email,
          displayName,
          passwordHash: hashPassword(password),
          codeHash: hashVerificationCode(code),
          createdAt: nowIso(),
          expiresAt: Date.now() + VERIFICATION_CODE_TTL_MS
        }
      ];
      writeDb(db);
      await sendVerificationCodeEmail(email, displayName, code);
      return sendJson(res, 200, {
        ok: true,
        message: EMAIL_DEV_MODE
          ? `Verification code generated. Dev mode is on, so the code was logged on the server for ${email}.`
          : "Verification code sent. Check your email and enter the code to finish account creation."
      });
    }

    if (method === "POST" && url.pathname === "/api/register/verify") {
      const email = normalizeEmail(body.email);
      const code = String(body.code || "").trim();
      const pending = db.verificationRequests.find((entry) => entry.email === email);

      if (!pending || pending.expiresAt < Date.now()) {
        return sendJson(res, 400, { error: "Verification code expired or not found. Request a new code." });
      }

      if (hashVerificationCode(code) !== pending.codeHash) {
        return sendJson(res, 401, { error: "Invalid verification code." });
      }

      const user = createUser({
        email: pending.email,
        displayName: pending.displayName,
        passwordHash: pending.passwordHash,
        role: "client",
        authProvider: "local"
      });
      db.users.push(user);
      db.verificationRequests = db.verificationRequests.filter((entry) => entry.email !== email);
      const newSession = createSession(user.id);
      db.sessions.push(newSession);
      writeDb(db);
      setSessionCookie(res, newSession.token);
      return sendJson(res, 201, buildSessionPayload(db, user.id));
    }

    if (method === "POST" && url.pathname === "/api/logout") {
      if (session) {
        db.sessions = db.sessions.filter((entry) => entry.token !== session.token);
        writeDb(db);
      }
      clearSessionCookie(res);
      return sendJson(res, 200, { ok: true });
    }

    if (!session) {
      return sendJson(res, 401, { error: "You must be logged in." });
    }

    const currentUser = db.users.find((user) => user.id === session.userId);
    if (!currentUser || !currentUser.active) {
      clearSessionCookie(res);
      return sendJson(res, 401, { error: "Session expired." });
    }

    if (method !== "GET") {
      validateCsrfOrThrow(session, req);
    }

    if (method === "GET" && url.pathname === "/api/me") {
      return sendJson(res, 200, buildSessionPayload(db, currentUser.id));
    }

  if (method === "POST" && url.pathname === "/api/users") {
    requireRole(currentUser, ["founder", "co-founder"]);
    const role = sanitizeRole(body.role);
    const email = normalizeEmail(body.email);
    const displayName = sanitizeText(body.displayName, 60);
    const password = String(body.password || "");

    if (!["co-founder", "admin", "manager", "support", "security", "client"].includes(role)) {
      return sendJson(res, 400, { error: "Role must be co-founder, admin, manager, support, security, or client." });
    }

    if (!email || !displayName || password.length < 8) {
      return sendJson(res, 400, {
        error: "Name, valid email, and an 8+ character password are required."
      });
    }

    if (db.users.some((user) => user.email === email)) {
      return sendJson(res, 409, { error: "That email is already in use." });
    }

    const user = createUser({ email, displayName, password, role });
    db.users.push(user);
    writeDb(db);
    return sendJson(res, 201, {
      user: serializeUser(user),
      message: "Account created."
    });
  }

  if (method === "PATCH" && url.pathname.startsWith("/api/users/")) {
    requireRole(currentUser, ["founder", "co-founder"]);
    const userId = url.pathname.split("/").pop();
    const target = db.users.find((user) => user.id === userId);

    if (!target) {
      return sendJson(res, 404, { error: "User not found." });
    }

    if (["founder", "co-founder"].includes(target.role) && target.id !== currentUser.id && currentUser.role !== "founder") {
      return sendJson(res, 403, { error: "Only the founder can manage founder or co-founder accounts." });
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

    writeDb(db);
    return sendJson(res, 200, { user: serializeUser(target) });
  }

  if (method === "GET" && url.pathname === "/api/team") {
    requireRole(currentUser, ["founder", "co-founder", "manager"]);
    return sendJson(res, 200, {
      users: db.users
        .filter((user) => ["founder", "co-founder", "admin", "manager", "support", "security"].includes(user.role))
        .map((user) => ({
          ...serializeUser(user),
          activeShift: getActiveShift(db, user.id)
        }))
    });
  }

  if (method === "POST" && url.pathname === "/api/attendance/clock-in") {
    requireRole(currentUser, ["founder", "co-founder", "admin", "manager", "support"]);
    const activeShift = getActiveShift(db, currentUser.id);
    if (activeShift) {
      return sendJson(res, 409, { error: "You are already clocked in." });
    }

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
    writeDb(db);
    return sendJson(res, 201, { shift });
  }

  if (method === "POST" && url.pathname === "/api/attendance/break-start") {
    requireRole(currentUser, ["founder", "co-founder", "admin", "manager", "support"]);
    const shift = getActiveShift(db, currentUser.id);
    if (!shift) {
      return sendJson(res, 409, { error: "You must clock in first." });
    }
    if (shift.breakStartedAt) {
      return sendJson(res, 409, { error: "Break already started." });
    }
    shift.status = "on_break";
    shift.breakStartedAt = nowIso();
    writeDb(db);
    return sendJson(res, 200, { shift });
  }

  if (method === "POST" && url.pathname === "/api/attendance/break-end") {
    requireRole(currentUser, ["founder", "co-founder", "admin", "manager", "support"]);
    const shift = getActiveShift(db, currentUser.id);
    if (!shift || !shift.breakStartedAt) {
      return sendJson(res, 409, { error: "No active break found." });
    }
    shift.breakMinutes += minutesBetween(shift.breakStartedAt, nowIso());
    shift.breakStartedAt = null;
    shift.status = "clocked_in";
    writeDb(db);
    return sendJson(res, 200, { shift });
  }

  if (method === "POST" && url.pathname === "/api/attendance/clock-out") {
    requireRole(currentUser, ["founder", "co-founder", "admin", "manager", "support"]);
    const shift = getActiveShift(db, currentUser.id);
    if (!shift) {
      return sendJson(res, 409, { error: "You are not clocked in." });
    }
    finishShift(shift);
    writeDb(db);
    return sendJson(res, 200, { shift });
  }

  if (method === "POST" && url.pathname.startsWith("/api/attendance/force-clock-out/")) {
    requireRole(currentUser, ["founder", "co-founder", "manager"]);
    const userId = url.pathname.split("/").pop();
    const target = db.users.find((user) => user.id === userId);

    if (!target) {
      return sendJson(res, 404, { error: "User not found." });
    }

    if (currentUser.role === "manager" && target.role !== "admin") {
      return sendJson(res, 403, { error: "Managers can only clock out admin accounts." });
    }

    const shift = getActiveShift(db, userId);
    if (!shift) {
      return sendJson(res, 404, { error: "That user is not clocked in." });
    }

    finishShift(shift);
    writeDb(db);
    return sendJson(res, 200, { shift });
  }

  if (method === "GET" && url.pathname === "/api/attendance") {
    requireRole(currentUser, ["founder", "co-founder", "admin", "manager", "support"]);
    const own = db.attendance.filter((shift) => shift.userId === currentUser.id).slice(-20).reverse();
    const active = ["founder", "co-founder", "manager"].includes(currentUser.role)
      ? db.attendance
          .filter((shift) => !shift.endedAt)
          .map((shift) => ({ ...shift, user: serializeUser(findUser(db, shift.userId)) }))
      : [];
    return sendJson(res, 200, { own, active });
  }

  if (method === "GET" && url.pathname === "/api/tickets") {
    const tickets = db.tickets
      .filter((ticket) => canViewTicket(currentUser, ticket))
      .map((ticket) => decorateTicket(db, ticket));
    return sendJson(res, 200, { tickets: tickets.reverse() });
  }

  if (method === "POST" && url.pathname === "/api/tickets") {
    const subject = sanitizeText(body.subject, 80);
    const plan = sanitizeText(body.plan, 30);
    const message = sanitizeText(body.message, 1200);
    const attachments = saveIncomingAttachments(body.attachments, currentUser.id);

    if (!subject || (!message && !attachments.length)) {
      return sendJson(res, 400, { error: "Subject and a message or attachment are required." });
    }

    const ticket = {
      id: createId("ticket"),
      ownerUserId: currentUser.id,
      subject,
      plan: plan || "Custom",
      status: "open",
      createdAt: nowIso(),
      updatedAt: nowIso(),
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
    writeDb(db);
    return sendJson(res, 201, { ticket: decorateTicket(db, ticket) });
  }

  if (method === "POST" && url.pathname.match(/^\/api\/tickets\/[^/]+\/reply$/)) {
    const ticketId = url.pathname.split("/")[3];
    const ticket = db.tickets.find((entry) => entry.id === ticketId);
    if (!ticket || !canViewTicket(currentUser, ticket)) {
      return sendJson(res, 404, { error: "Ticket not found." });
    }

    const message = sanitizeText(body.message, 1200);
    const attachments = saveIncomingAttachments(body.attachments, currentUser.id);
    if (!message && !attachments.length) {
      return sendJson(res, 400, { error: "Message or attachment is required." });
    }

    if (currentUser.role === "manager") {
      return sendJson(res, 403, { error: "Managers do not have ticket panel access." });
    }

    ticket.messages.push({
      id: createId("msg"),
      authorUserId: currentUser.id,
      body: message,
      createdAt: nowIso(),
      attachments
    });
    ticket.updatedAt = nowIso();
    writeDb(db);
    return sendJson(res, 201, { ticket: decorateTicket(db, ticket) });
  }

  if (method === "PATCH" && url.pathname.match(/^\/api\/tickets\/[^/]+$/)) {
    const ticketId = url.pathname.split("/")[3];
    const ticket = db.tickets.find((entry) => entry.id === ticketId);
    if (!ticket || !canViewTicket(currentUser, ticket)) {
      return sendJson(res, 404, { error: "Ticket not found." });
    }

    if (!["founder", "co-founder", "admin", "support"].includes(currentUser.role)) {
      return sendJson(res, 403, { error: "Only founder, co-founder, admin, and support can manage ticket state." });
    }

    if (body.status && ["open", "in_progress", "closed"].includes(body.status)) {
      ticket.status = body.status;
      ticket.closedAt = body.status === "closed" ? nowIso() : null;
    }

    if (body.assignTo === "me") {
      ticket.assignedUserId = currentUser.id;
    }

    ticket.updatedAt = nowIso();
    writeDb(db);
    return sendJson(res, 200, { ticket: decorateTicket(db, ticket) });
  }

  if (method === "GET" && url.pathname === "/api/owner/overview") {
    requireRole(currentUser, ["founder", "co-founder"]);
    const openTickets = db.tickets.filter((ticket) => ticket.status !== "closed").length;
    const activeShifts = db.attendance.filter((shift) => !shift.endedAt).length;
    return sendJson(res, 200, {
      stats: {
        totalUsers: db.users.length,
        totalClients: db.users.filter((user) => user.role === "client").length,
        totalStaff: db.users.filter((user) => user.role !== "client").length,
        openTickets,
        activeShifts
      },
      users: db.users.map(serializeUser),
      tickets: db.tickets.map((ticket) => decorateTicket(db, ticket)).reverse(),
      attendance: db.attendance
        .slice(-30)
        .reverse()
        .map((shift) => ({ ...shift, user: serializeUser(findUser(db, shift.userId)) }))
    });
  }

    return sendJson(res, 404, { error: "Not found." });
  } catch (error) {
    const statusCode = error.statusCode || 500;
    return sendJson(res, statusCode, {
      error: statusCode === 500 ? "Internal server error." : error.message
    });
  }
}

async function handleDiscordAuthStart(res) {
  if (!isDiscordAuthConfigured()) {
    redirect(res, "/?error=Discord%20login%20is%20not%20configured#portal");
    return;
  }

  const authUrl = new URL("https://discord.com/oauth2/authorize");
  authUrl.searchParams.set("client_id", DISCORD_CLIENT_ID);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("redirect_uri", DISCORD_REDIRECT_URI);
  authUrl.searchParams.set("scope", "identify");
  authUrl.searchParams.set("prompt", "consent");
  redirect(res, authUrl.toString());
}

async function handleDiscordAuthCallback(res, url) {
  if (!isDiscordAuthConfigured()) {
    redirect(res, "/?error=Discord%20login%20is%20not%20configured#portal");
    return;
  }

  const code = url.searchParams.get("code");
  if (!code) {
    redirect(res, "/?error=Discord%20did%20not%20return%20a%20login%20code#portal");
    return;
  }

  try {
    const tokens = await exchangeDiscordCode(code);
    const profile = await discordApi("https://discord.com/api/users/@me", {
      headers: {
        Authorization: `Bearer ${tokens.access_token}`
      }
    });
    const member = await fetchDiscordMember(profile.id);
    const roleIds = Array.isArray(member.roles) ? member.roles : [];

    if (!roleIds.includes(DISCORD_REQUIRED_ROLE_ID)) {
      redirect(res, "/?error=You%20do%20not%20have%20the%20required%20Discord%20role#portal");
      return;
    }

    const db = readDb();
    let user = db.users.find((entry) => entry.discordId === profile.id);

    if (!user) {
      user = db.users.find((entry) => normalizeEmail(entry.email) === normalizeEmail(profile.email || ""));
      if (user) {
        user.discordId = profile.id;
        user.discordUsername = `${profile.username}${profile.discriminator && profile.discriminator !== "0" ? `#${profile.discriminator}` : ""}`;
        user.authProvider = user.authProvider || "discord";
      }
    }

    if (!user) {
      user = createDiscordUser(profile);
      db.users.push(user);
    } else {
      user.displayName = sanitizeText(profile.global_name || profile.username || user.displayName, 60) || user.displayName;
      user.discordUsername =
        `${profile.username}${profile.discriminator && profile.discriminator !== "0" ? `#${profile.discriminator}` : ""}` ||
        user.discordUsername;
      user.authProvider = user.authProvider || "discord";
      user.active = true;
    }

    const newSession = createSession(user.id);
    db.sessions = db.sessions.filter((entry) => entry.userId !== user.id);
    db.sessions.push(newSession);
    writeDb(db);
    setSessionCookie(res, newSession.token);
    redirect(res, "/?auth=success#client");
  } catch (error) {
    console.error(error);
    redirect(res, "/?error=Discord%20login%20failed.%20Please%20try%20again#portal");
  }
}

async function serveStatic(req, res, pathname) {
  if (pathname.startsWith("/uploads/")) {
    const uploadPath = path.join(UPLOADS_DIR, pathname.replace(/^\/uploads\//, ""));
    if (!uploadPath.startsWith(UPLOADS_DIR) || !fs.existsSync(uploadPath) || fs.statSync(uploadPath).isDirectory()) {
      sendText(res, 404, "Not found");
      return;
    }

    const uploadExt = path.extname(uploadPath).toLowerCase();
    const uploadMimeTypes = {
      ".png": "image/png",
      ".jpg": "image/jpeg",
      ".jpeg": "image/jpeg",
      ".webp": "image/webp",
      ".gif": "image/gif",
      ".pdf": "application/pdf",
      ".txt": "text/plain; charset=utf-8",
      ".log": "text/plain; charset=utf-8",
      ".json": "application/json; charset=utf-8"
    };

    res.writeHead(200, { "Content-Type": uploadMimeTypes[uploadExt] || "application/octet-stream" });
    fs.createReadStream(uploadPath).pipe(res);
    return;
  }

  if (pathname === "/staff.html") {
    const db = readDb();
    const cookies = parseCookies(req.headers.cookie || "");
    const session = getSession(db, cookies[SESSION_COOKIE]);
    const user = session ? findUser(db, session.userId) : null;

    if (!user || !user.active || !isStaffUser(user)) {
      redirect(res, "/#portal");
      return;
    }
  }

  const requestedPath = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
  let filePath = resolveStaticFile(requestedPath);

  if (!filePath) {
    filePath = resolveStaticFile("index.html");
  }

  if (!filePath) {
    sendText(res, 500, "Static site files are missing. Make sure the deployment includes the public website files.");
    return;
  }

  const ext = path.extname(filePath).toLowerCase();
  const mimeTypes = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8"
  };

  res.writeHead(200, { "Content-Type": mimeTypes[ext] || "application/octet-stream" });
  fs.createReadStream(filePath).pipe(res);
}

function resolveStaticFile(relativePath) {
  const normalizedPath = String(relativePath || "")
    .replace(/^\/+/, "")
    .replace(/\\/g, "/");

  if (!normalizedPath || normalizedPath.includes("..")) {
    return null;
  }

  const candidateRoots = [PUBLIC_DIR, ROOT];
  for (const baseDir of candidateRoots) {
    const candidate = path.join(baseDir, normalizedPath);
    if (!candidate.startsWith(baseDir)) {
      continue;
    }
    if (fs.existsSync(candidate) && !fs.statSync(candidate).isDirectory()) {
      return candidate;
    }
  }

  return null;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      if (!chunks.length) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch (error) {
        reject(new Error("Invalid JSON body."));
      }
    });
    req.on("error", reject);
  });
}

function buildSessionPayload(db, userId) {
  const user = findUser(db, userId);
  const session = db.sessions.find((entry) => entry.userId === userId);
  return {
    user: serializeUser(user),
    csrfToken: session ? session.csrfToken : null
  };
}

function createUser({
  email,
  displayName,
  password,
  passwordHash,
  role,
  authProvider = "local",
  discordId = null,
  discordUsername = null
}) {
  return {
    id: createId("user"),
    email,
    displayName,
    role,
    active: true,
    createdAt: nowIso(),
    password: passwordHash || (password ? hashPassword(password) : null),
    authProvider,
    discordId,
    discordUsername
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
    messages: ticket.messages.map((message) => ({
      ...message,
      attachments: Array.isArray(message.attachments) ? message.attachments : [],
      author: serializeUser(findUser(db, message.authorUserId))
    }))
  };
}

function createSession(userId) {
  return {
    token: signToken(createId("session")),
    userId,
    csrfToken: crypto.randomBytes(18).toString("hex"),
    expiresAt: Date.now() + SESSION_TTL_MS
  };
}

function createDiscordUser(profile) {
  const email = normalizeEmail(profile.email) || `discord-${profile.id}@cyberbot-nexus.local`;
  const displayName = sanitizeText(profile.global_name || profile.username || `Discord User ${profile.id}`, 60);
  const discordUsername = `${profile.username}${profile.discriminator && profile.discriminator !== "0" ? `#${profile.discriminator}` : ""}`;
  return createUser({
    email,
    displayName,
    password: "",
    role: "client",
    authProvider: "discord",
    discordId: profile.id,
    discordUsername
  });
}

function getSession(db, token) {
  if (!token) return null;
  const session = db.sessions.find((entry) => entry.token === token);
  if (!session) return null;
  if (session.expiresAt < Date.now()) {
    db.sessions = db.sessions.filter((entry) => entry.token !== token);
    writeDb(db);
    return null;
  }
  return session;
}

function signToken(value) {
  const signature = crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(value)
    .digest("hex");
  return `${value}.${signature}`;
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hashed = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${hashed}`;
}

function verifyPassword(password, stored) {
  const [salt, hashed] = String(stored || "").split(":");
  if (!salt || !hashed) return false;
  const attempt = crypto.scryptSync(password, salt, 64);
  const source = Buffer.from(hashed, "hex");
  return source.length === attempt.length && crypto.timingSafeEqual(source, attempt);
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

function validateCsrfOrThrow(session, req) {
  const token = req.headers["x-csrf-token"];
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

function applySecurityHeaders(res) {
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
  );
}

function sendJson(res, statusCode, payload) {
  res.writeHead(statusCode, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(payload));
}

function sendText(res, statusCode, text) {
  res.writeHead(statusCode, { "Content-Type": "text/plain; charset=utf-8" });
  res.end(text);
}

function setSessionCookie(res, token) {
  res.setHeader(
    "Set-Cookie",
    `${SESSION_COOKIE}=${encodeURIComponent(
      token
    )}; HttpOnly; Path=/; SameSite=Strict; Max-Age=${SESSION_TTL_MS / 1000}`
  );
}

function clearSessionCookie(res) {
  res.setHeader("Set-Cookie", `${SESSION_COOKIE}=; HttpOnly; Path=/; SameSite=Strict; Max-Age=0`);
}

function sanitizeText(value, maxLength) {
  return String(value || "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxLength);
}

function saveIncomingAttachments(incomingAttachments, userId) {
  if (!incomingAttachments) return [];
  if (!Array.isArray(incomingAttachments)) {
    const error = new Error("Attachments must be an array.");
    error.statusCode = 400;
    throw error;
  }
  if (incomingAttachments.length > MAX_ATTACHMENTS) {
    const error = new Error(`You can upload up to ${MAX_ATTACHMENTS} attachments per message.`);
    error.statusCode = 400;
    throw error;
  }

  return incomingAttachments.map((attachment) => saveAttachment(attachment, userId));
}

function pruneExpiredVerificationRequests(db) {
  const before = db.verificationRequests?.length || 0;
  db.verificationRequests = (db.verificationRequests || []).filter((entry) => entry.expiresAt > Date.now());
  if ((db.verificationRequests?.length || 0) !== before) {
    writeDb(db);
  }
}

function pruneClosedTickets(db) {
  const cutoff = Date.now() - CLOSED_TICKET_RETENTION_MS;
  const tickets = db.tickets || [];
  const kept = [];
  let changed = false;

  for (const ticket of tickets) {
    const closedAtMs = ticket.closedAt ? new Date(ticket.closedAt).getTime() : 0;
    if (ticket.status === "closed" && closedAtMs && closedAtMs < cutoff) {
      deleteTicketAttachments(ticket);
      changed = true;
      continue;
    }
    kept.push(ticket);
  }

  if (changed) {
    db.tickets = kept;
    writeDb(db);
  }
}

function deleteTicketAttachments(ticket) {
  for (const message of ticket.messages || []) {
    for (const attachment of message.attachments || []) {
      if (!attachment?.url?.startsWith("/uploads/")) continue;
      const filename = attachment.url.replace("/uploads/", "");
      const fullPath = path.join(UPLOADS_DIR, filename);
      if (fullPath.startsWith(UPLOADS_DIR) && fs.existsSync(fullPath)) {
        fs.unlinkSync(fullPath);
      }
    }
  }
}

function saveAttachment(attachment, userId) {
  const name = sanitizeAttachmentName(attachment?.name || "upload");
  const dataUrl = String(attachment?.dataUrl || "");
  const type = String(attachment?.type || "").toLowerCase();
  const match = dataUrl.match(/^data:([^;]+);base64,(.+)$/);

  if (!match) {
    const error = new Error("Invalid attachment format.");
    error.statusCode = 400;
    throw error;
  }

  const mimeType = match[1].toLowerCase();
  const base64 = match[2];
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

  if (!ext) {
    const error = new Error("Only images, PDF, TXT, and JSON attachments are allowed.");
    error.statusCode = 400;
    throw error;
  }

  const buffer = Buffer.from(base64, "base64");
  if (!buffer.length || buffer.length > MAX_ATTACHMENT_BYTES) {
    const error = new Error("Attachment is empty or exceeds the 5 MB limit.");
    error.statusCode = 400;
    throw error;
  }

  const filename = `${createId(`file_${userId}`)}${ext}`;
  const fullPath = path.join(UPLOADS_DIR, filename);
  fs.writeFileSync(fullPath, buffer);

  return {
    id: createId("attachment"),
    name,
    type: type || mimeType,
    mimeType,
    size: buffer.length,
    url: `/uploads/${filename}`
  };
}

function sanitizeAttachmentName(value) {
  return String(value || "upload")
    .replace(/[^a-zA-Z0-9._ -]/g, "")
    .trim()
    .slice(0, 80) || "upload";
}

function createVerificationCode() {
  return String(Math.floor(100000 + Math.random() * 900000));
}

function hashVerificationCode(code) {
  return crypto.createHash("sha256").update(String(code)).digest("hex");
}

function isEmailVerificationConfigured() {
  return Boolean((RESEND_API_KEY && EMAIL_FROM) || EMAIL_DEV_MODE);
}

async function sendVerificationCodeEmail(email, displayName, code) {
  if (EMAIL_DEV_MODE) {
    console.log(`[CyberBot Nexus] Verification code for ${email} (${displayName}): ${code}`);
    return;
  }

  if (!RESEND_API_KEY || !EMAIL_FROM) {
    const error = new Error("Email verification is not configured on the server.");
    error.statusCode = 500;
    throw error;
  }

  const response = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${RESEND_API_KEY}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      from: EMAIL_FROM,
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
    const error = new Error(`Failed to send verification email.${payload ? ` ${payload}` : ""}`);
    error.statusCode = 500;
    throw error;
  }
}

function escapeHtmlForEmail(value) {
  return String(value || "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function sanitizeRole(value) {
  return String(value || "").trim().toLowerCase();
}

function normalizeEmail(value) {
  const email = String(value || "").trim().toLowerCase();
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ? email : "";
}

function createId(prefix) {
  return `${prefix}_${crypto.randomBytes(8).toString("hex")}`;
}

function isDiscordAuthConfigured() {
  return Boolean(
    DISCORD_CLIENT_ID &&
      DISCORD_CLIENT_SECRET &&
      DISCORD_GUILD_ID &&
      DISCORD_REQUIRED_ROLE_ID &&
      DISCORD_BOT_TOKEN
  );
}

async function exchangeDiscordCode(code) {
  const body = new URLSearchParams({
    client_id: DISCORD_CLIENT_ID,
    client_secret: DISCORD_CLIENT_SECRET,
    grant_type: "authorization_code",
    code,
    redirect_uri: DISCORD_REDIRECT_URI
  });

  return discordApi("https://discord.com/api/oauth2/token", {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded"
    },
    body: body.toString()
  });
}

async function fetchDiscordMember(userId) {
  return discordApi(`https://discord.com/api/guilds/${DISCORD_GUILD_ID}/members/${userId}`, {
    headers: {
      Authorization: `Bot ${DISCORD_BOT_TOKEN}`
    }
  });
}

async function discordApi(url, options = {}) {
  const response = await fetch(url, options);
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(payload.error_description || payload.message || "Discord API request failed.");
    error.statusCode = response.status;
    throw error;
  }
  return payload;
}

function nowIso() {
  return new Date().toISOString();
}

function minutesBetween(startIso, endIso) {
  const ms = new Date(endIso).getTime() - new Date(startIso).getTime();
  return Math.max(0, Math.round(ms / 60000));
}

function getPlans() {
  return [
    {
      id: "starter",
      name: "Starter",
      color: "teal",
      monthlyPrice: "$3 / Month",
      yearlyPrice: "$30 / Year",
      blurb: "Ideal for personal or small servers",
      features: ["Basic bot setup", "Essential commands", "Standard support"]
    },
    {
      id: "growth",
      name: "Growth",
      color: "blue",
      monthlyPrice: "$10 / Month",
      yearlyPrice: "$100 / Year",
      blurb: "Best for growing communities",
      features: [
        "Advanced commands",
        "Auto moderation",
        "Basic economy system",
        "Priority setup"
      ]
    },
    {
      id: "pro",
      name: "Pro",
      color: "violet",
      monthlyPrice: "$15 / Month",
      yearlyPrice: "$150 / Year",
      blurb: "Built for active communities",
      features: ["Custom commands", "Ticket system", "Auto roles", "Economy system", "Priority support"]
    },
    {
      id: "elite",
      name: "Elite",
      color: "gold",
      monthlyPrice: "$25 / Month",
      yearlyPrice: "$250 / Year",
      blurb: "Maximum performance package",
      features: [
        "Everything in Pro",
        "Advanced automation systems",
        "Full customization",
        "Faster updates",
        "Premium support"
      ]
    }
  ];
}

function ensureDatabase() {
  if (!fs.existsSync(DB_PATH)) {
    const seed = {
      users: [],
      sessions: [],
      verificationRequests: [],
      tickets: [],
      attendance: []
    };
    fs.writeFileSync(DB_PATH, JSON.stringify(seed, null, 2));
  }
}

function ensureDirectory(target) {
  if (!fs.existsSync(target)) {
    fs.mkdirSync(target, { recursive: true });
  }
}

function readDb() {
  const db = JSON.parse(fs.readFileSync(DB_PATH, "utf8"));
  db.users ||= [];
  db.sessions ||= [];
  db.verificationRequests ||= [];
  db.tickets ||= [];
  db.attendance ||= [];
  return db;
}

function writeDb(db) {
  fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
}

function redirect(res, location) {
  res.writeHead(302, { Location: location });
  res.end();
}

process.on("uncaughtException", (error) => {
  if (error && error.statusCode) {
    return;
  }
  console.error(error);
});

process.on("unhandledRejection", (error) => {
  console.error(error);
});
