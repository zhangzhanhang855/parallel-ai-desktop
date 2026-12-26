import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

import bcrypt from "bcryptjs";
import connectMongo from "connect-mongo";
import express from "express";
import session from "express-session";
import helmet from "helmet";
import mongoose from "mongoose";

import {
  connectDatabase,
  User,
  ApiBinding,
  CreditTransaction,
  UserPreference
} from "./database.js";

import {
  aiFetch,
  createUserApiKey,
  decryptApiKey,
  deleteUserApiKey,
  encryptApiKey,
  getApiKeyCredits
} from "./grsai.js";

/* =========================================================================
   应用配置
   ========================================================================= */

const app = express();
const currentFile = fileURLToPath(import.meta.url);
const currentDir = path.dirname(currentFile);
const publicDir = path.join(currentDir, "public");

const isProduction = process.env.NODE_ENV === "production";
const port = Number(process.env.PORT || 10000);

app.disable("x-powered-by");

if (isProduction) {
  // Render Web Service 位于代理之后，允许 Express 正确识别 HTTPS。
  app.set("trust proxy", 1);
}

app.use(
  helmet({
    // 前端有内嵌脚本及样式，暂时不启用 CSP。
    // 部署前建议逐步改为外部脚本、样式后再启用严格 CSP。
    contentSecurityPolicy: false,
    crossOriginEmbedderPolicy: false
  })
);

app.use(
  express.json({
    limit: "12mb",
    strict: true
  })
);

app.use(
  express.urlencoded({
    extended: false,
    limit: "12mb"
  })
);

/* =========================================================================
   Session 配置
   ========================================================================= */

const sessionSecret = process.env.SESSION_SECRET;

if (!sessionSecret || sessionSecret.length < 32) {
  throw new Error(
    "Render 环境变量 SESSION_SECRET 必须填写，且至少 32 个字符"
  );
}

const sessionDays = Math.min(
  90,
  Math.max(1, Number(process.env.SESSION_DAYS || 30))
);

const MongoStore = connectMongo.create({
  mongoUrl: process.env.MONGODB_URI,
  dbName: process.env.MONGODB_DB_NAME || "parallel_ai_studio",
  collectionName: "sessions",
  ttl: sessionDays * 24 * 60 * 60,
  autoRemove: "native"
});

app.use(
  session({
    name: "pai.sid",
    secret: sessionSecret,
    store: MongoStore,
    resave: false,
    saveUninitialized: false,
    rolling: true,
    cookie: {
      httpOnly: true,
      secure: isProduction,
      sameSite: "lax",
      maxAge: sessionDays * 24 * 60 * 60 * 1000
    }
  })
);

/* =========================================================================
   简单请求频率限制
   ========================================================================= */

function createMemoryRateLimiter({
  windowMs,
  max,
  message
}) {
  const buckets = new Map();

  // 定期清理已过期记录，避免 Map 无限增长。
  const cleanupTimer = setInterval(() => {
    const now = Date.now();

    for (const [key, item] of buckets.entries()) {
      if (item.resetAt <= now) {
        buckets.delete(key);
      }
    }
  }, Math.max(windowMs, 60_000));

  cleanupTimer.unref?.();

  return function rateLimiter(req, res, next) {
    const key = String(
      req.ip || req.socket?.remoteAddress || "unknown"
    );

    const now = Date.now();
    let item = buckets.get(key);

    if (!item || item.resetAt <= now) {
      item = {
        count: 0,
        resetAt: now + windowMs
      };
      buckets.set(key, item);
    }

    item.count += 1;

    res.setHeader(
      "RateLimit-Limit",
      String(max)
    );
    res.setHeader(
      "RateLimit-Remaining",
      String(Math.max(0, max - item.count))
    );
    res.setHeader(
      "RateLimit-Reset",
      String(Math.ceil(item.resetAt / 1000))
    );

    if (item.count > max) {
      return res.status(429).json({
        ok: false,
        error: message || "请求过于频繁，请稍后重试"
      });
    }

    next();
  };
}

const authRateLimit = createMemoryRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 30,
  message: "登录或注册请求过于频繁，请稍后重试"
});

const apiRateLimit = createMemoryRateLimiter({
  windowMs: 60 * 1000,
  max: 180,
  message: "请求过于频繁，请稍后重试"
});

/* =========================================================================
   请求与输入处理工具
   ========================================================================= */

function sendError(res, status, message, code) {
  return res.status(status).json({
    ok: false,
    error: message,
    ...(code ? { code } : {})
  });
}

function safeString(value, maxLength = 1000) {
  return String(value ?? "").trim().slice(0, maxLength);
}

function normalizeUsername(value) {
  return safeString(value, 32).toLowerCase();
}

function validUsername(value) {
  return /^[a-zA-Z0-9_]{3,32}$/.test(value);
}

function isAuthenticated(req) {
  return Boolean(req.session?.userId);
}

function publicUser(user) {
  return {
    uid: user.uid,
    username: user.username,
    nickname: user.nickname || "",
    role: user.role,
    status: user.status,
    credits: Number(user.credits || 0),
    creditsSyncedAt: user.creditsSyncedAt || null,
    totalRedeemed: Number(user.totalRedeemed || 0),
    createdAt: user.createdAt || null,
    lastLoginAt: user.lastLoginAt || null
  };
}

async function getCurrentUser(req) {
  if (!isAuthenticated(req)) {
    return null;
  }

  return User.findById(req.session.userId);
}

function requireAuth(req, res, next) {
  if (!isAuthenticated(req)) {
    return sendError(res, 401, "请先登录", "AUTH_REQUIRED");
  }

  next();
}

function requireAdmin(req, res, next) {
  if (!isAuthenticated(req)) {
    return sendError(res, 401, "请先登录", "AUTH_REQUIRED");
  }

  User.findById(req.session.userId)
    .select("role status")
    .then((user) => {
      if (!user || user.status !== "active") {
        return sendError(res, 401, "账户无效或已停用", "ACCOUNT_INVALID");
      }

      if (user.role !== "admin") {
        return sendError(res, 403, "没有管理员权限", "ADMIN_REQUIRED");
      }

      req.currentAdminId = user._id;
      next();
    })
    .catch(next);
}

function getUserId(req) {
  return new mongoose.Types.ObjectId(req.session.userId);
}

/**
 * 只接受站内相对路径，用于前端登录后的安全跳转。
 */
function safeReturnPath(value) {
  const target = safeString(value, 500);

  if (!target.startsWith("/") || target.startsWith("//")) {
    return "/";
  }

  return target;
}

/**
 * 防止不同网站伪造状态变更请求。
 * 同站请求如果提供 Origin，则必须匹配当前请求的 Host。
 */
function sameOriginGuard(req, res, next) {
  const origin = req.get("origin");

  if (!origin) {
    return next();
  }

  try {
    const originUrl = new URL(origin);
    const requestHost = req.get("host");

    if (
      !requestHost ||
      originUrl.host.toLowerCase() !== requestHost.toLowerCase()
    ) {
      return sendError(
        res,
        403,
        "请求来源验证失败",
        "ORIGIN_REJECTED"
      );
    }

    next();
  } catch {
    return sendError(
      res,
      403,
      "请求来源无效",
      "ORIGIN_INVALID"
    );
  }
}

/* =========================================================================
   请求日志

   不记录密码、管理 Token、完整用户 API Key 或完整请求体。
   ========================================================================= */

app.use((req, res, next) => {
  const startedAt = Date.now();

  res.on("finish", () => {
    const elapsed = Date.now() - startedAt;

    console.log(
      `${req.method} ${req.path} ${res.statusCode} ${elapsed}ms`
    );
  });

  next();
});

/* =========================================================================
   健康检查
   ========================================================================= */

app.get("/health", (_req, res) => {
  const mongoState = mongoose.connection.readyState;

  res.status(mongoState === 1 ? 200 : 503).json({
    ok: mongoState === 1,
    service: "parallel-ai-studio",
    database: mongoState === 1 ? "connected" : "disconnected",
    timestamp: new Date().toISOString()
  });
});

/* =========================================================================
   API Key 绑定工具
   ========================================================================= */

async function getActiveApiBindingForUser(userId) {
  const binding = await ApiBinding.findOne({
    userId,
    status: "active"
  }).select("+encryptedKey.ciphertext +encryptedKey.iv +encryptedKey.authTag");

  if (!binding) {
    throw new Error("账户没有已启用的 AI API Key");
  }

  return binding;
}

function decryptBindingKey(binding) {
  return decryptApiKey({
    ciphertext: binding.encryptedKey?.ciphertext,
    iv: binding.encryptedKey?.iv,
    authTag: binding.encryptedKey?.authTag
  });
}

/* =========================================================================
   登录状态
   ========================================================================= */

app.get("/api/auth/session", async (req, res, next) => {
  try {
    if (!isAuthenticated(req)) {
      return res.json({
        ok: true,
        authenticated: false,
        user: null
      });
    }

    const user = await User.findById(req.session.userId);

    if (!user || user.status !== "active") {
      req.session.destroy(() => {});

      return res.json({
        ok: true,
        authenticated: false,
        user: null
      });
    }

    res.setHeader("Cache-Control", "no-store");

    return res.json({
      ok: true,
      authenticated: true,
      user: publicUser(user)
    });
  } catch (error) {
    next(error);
  }
});

/* =========================================================================
   注册
   ========================================================================= */

app.post(
  "/api/auth/register",
  authRateLimit,
  sameOriginGuard,
  async (req, res, next) => {
    let createdProviderKey = null;
    let pendingUser = null;

    try {
      if (process.env.ALLOW_REGISTRATION === "false") {
        return sendError(res, 403, "当前暂不开放注册", "REGISTRATION_DISABLED");
      }

      const username = safeString(req.body?.username, 32);
      const normalizedUsername = normalizeUsername(username);
      const password = String(req.body?.password || "");
      const nickname = safeString(req.body?.nickname, 50);

      if (!validUsername(username)) {
        return sendError(
          res,
          400,
          "用户名需为 3～32 位英文、数字或下划线",
          "INVALID_USERNAME"
        );
      }

      if (password.length < 10 || password.length > 200) {
        return sendError(
          res,
          400,
          "密码长度需为 10～200 个字符",
          "INVALID_PASSWORD"
        );
      }

      const existingUser = await User.findOne({
        normalizedUsername
      }).select("_id");

      if (existingUser) {
        return sendError(
          res,
          409,
          "该用户名已被使用",
          "USERNAME_EXISTS"
        );
      }

      const passwordHash = await bcrypt.hash(
        password,
        Number(process.env.BCRYPT_ROUNDS || 12)
      );

      const initialCredits = Math.max(
        0,
        Number(process.env.INITIAL_CREDITS || 0)
      );

      if (!Number.isFinite(initialCredits)) {
        return sendError(
          res,
          500,
          "服务器初始积分配置无效",
          "INVALID_SERVER_CREDIT_CONFIG"
        );
      }

      // 使用随机 UID，并依靠 MongoDB 唯一索引保证唯一性。
      // 为减少账户资料长期占用，UID 仅作为展示编号，不代替数据库 _id。
      const uid = Number(
        `${Date.now().toString().slice(-8)}${crypto
          .randomInt(100, 1000)
          .toString()}`
      );

      pendingUser = await User.create({
        uid,
        username,
        normalizedUsername,
        nickname: nickname || username,
        passwordHash,
        role: "user",
        status: "pending",
        credits: initialCredits
      });

      createdProviderKey = await createUserApiKey({
        uid,
        credits: initialCredits,
        expireTime: Number(
          process.env.GRSAI_KEY_EXPIRE_TIME || 0
        )
      });

      const encryptedKey = encryptApiKey(createdProviderKey.key);

      await ApiBinding.create({
        userId: pendingUser._id,
        provider: "grsai",
        providerKeyId: createdProviderKey.id,
        keyName: createdProviderKey.name,
        encryptedKey,
        type: 1,
        status: "active",
        lastKnownCredits: Number(
          createdProviderKey.credits || initialCredits
        ),
        expireTime: Number(createdProviderKey.expireTime || 0)
      });

      pendingUser.status = "active";
      pendingUser.credits = Number(
        createdProviderKey.credits ?? initialCredits
      );
      pendingUser.creditsSyncedAt = new Date();
      await pendingUser.save();

      if (initialCredits > 0) {
        await CreditTransaction.create({
          userId: pendingUser._id,
          type: "register_bonus",
          amount: initialCredits,
          balanceBefore: 0,
          balanceAfter: initialCredits,
          description: "注册初始积分",
          status: "success"
        });
      }

      await UserPreference.create({
        ownerId: pendingUser._id,
        theme: "obsidian"
      });

      // 重新生成 session，减少会话固定攻击风险。
      await new Promise((resolve, reject) => {
        req.session.regenerate((error) => {
          if (error) reject(error);
          else resolve();
        });
      });

      req.session.userId = String(pendingUser._id);
      req.session.userUid = pendingUser.uid;

      await new Promise((resolve, reject) => {
        req.session.save((error) => {
          if (error) reject(error);
          else resolve();
        });
      });

      return res.status(201).json({
        ok: true,
        message: "注册成功",
        user: publicUser(pendingUser)
      });
    } catch (error) {
      // 如果远端 Key 已创建，但后续数据库保存失败，尽力撤销远端 Key。
      if (createdProviderKey?.key) {
        try {
          await deleteUserApiKey(createdProviderKey.key);
        } catch (deleteError) {
          console.error(
            "注册失败后的 GRSAI API Key 回滚失败；需要人工核对：",
            deleteError.message
          );
        }
      }

      if (pendingUser?._id) {
        try {
          await ApiBinding.deleteMany({
            userId: pendingUser._id
          });

          await UserPreference.deleteMany({
            ownerId: pendingUser._id
          });

          await CreditTransaction.deleteMany({
            userId: pendingUser._id
          });

          await User.deleteOne({
            _id: pendingUser._id
          });
        } catch (cleanupError) {
          console.error(
            "注册失败后的 MongoDB 清理失败：",
            cleanupError.message
          );
        }
      }

      if (error?.code === 11000) {
        return sendError(
          res,
          409,
          "用户名或用户编号冲突，请重试",
          "DUPLICATE_USER"
        );
      }

      next(error);
    }
  }
);

/* =========================================================================
   登录
   ========================================================================= */

app.post(
  "/api/auth/login",
  authRateLimit,
  sameOriginGuard,
  async (req, res, next) => {
    try {
      const normalizedUsername = normalizeUsername(req.body?.username);
      const password = String(req.body?.password || "");

      if (!normalizedUsername || !password) {
        return sendError(
          res,
          400,
          "请输入用户名和密码",
          "MISSING_CREDENTIALS"
        );
      }

      const user = await User.findOne({
        normalizedUsername
      }).select("+passwordHash");

      // 用户不存在与密码不正确使用相同提示，降低用户名枚举风险。
      if (!user) {
        await bcrypt.compare(
          password,
          "$2a$12$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
        ).catch(() => false);

        return sendError(
          res,
          401,
          "用户名或密码错误",
          "INVALID_LOGIN"
        );
      }

      if (user.status === "suspended") {
        return sendError(
          res,
          403,
          "账户已停用，请联系管理员",
          "ACCOUNT_SUSPENDED"
        );
      }

      if (user.status !== "active") {
        return sendError(
          res,
          403,
          "账户当前不可用",
          "ACCOUNT_NOT_ACTIVE"
        );
      }

      const passwordOk = await bcrypt.compare(
        password,
        user.passwordHash
      );

      if (!passwordOk) {
        return sendError(
          res,
          401,
          "用户名或密码错误",
          "INVALID_LOGIN"
        );
      }

      user.lastLoginAt = new Date();
      user.lastSeenAt = new Date();
      await user.save();

      await new Promise((resolve, reject) => {
        req.session.regenerate((error) => {
          if (error) reject(error);
          else resolve();
        });
      });

      req.session.userId = String(user._id);
      req.session.userUid = user.uid;

      await new Promise((resolve, reject) => {
        req.session.save((error) => {
          if (error) reject(error);
          else resolve();
        });
      });

      return res.json({
        ok: true,
        message: "登录成功",
        user: publicUser(user)
      });
    } catch (error) {
      next(error);
    }
  }
);

/* =========================================================================
   退出登录
   ========================================================================= */

app.post(
  "/api/auth/logout",
  sameOriginGuard,
  async (req, res, next) => {
    try {
      if (!req.session) {
        return res.json({ ok: true });
      }

      await new Promise((resolve, reject) => {
        req.session.destroy((error) => {
          if (error) reject(error);
          else resolve();
        });
      });

      res.clearCookie("pai.sid", {
        httpOnly: true,
        secure: isProduction,
        sameSite: "lax"
      });

      return res.json({
        ok: true,
        message: "已退出登录"
      });
    } catch (error) {
      next(error);
    }
  }
);

/* =========================================================================
   当前账户资料
   ========================================================================= */

app.get(
  "/api/account/me",
  requireAuth,
  async (req, res, next) => {
    try {
      const user = await getCurrentUser(req);

      if (!user || user.status !== "active") {
        return sendError(
          res,
          401,
          "账户不存在或已停用",
          "ACCOUNT_INVALID"
        );
      }

      const binding = await ApiBinding.findOne({
        userId: user._id
      }).select("provider status lastKnownCredits lastSyncAt expireTime");

      return res.json({
        ok: true,
        user: publicUser(user),
        api: binding
          ? {
              provider: binding.provider,
              status: binding.status,
              lastKnownCredits: binding.lastKnownCredits,
              lastSyncAt: binding.lastSyncAt,
              expireTime: binding.expireTime
            }
          : null
      });
    } catch (error) {
      next(error);
    }
  }
);

/* =========================================================================
   当前账户积分查询

   当前前端计划每 5 秒请求一次。
   服务端向 GRSAI 查询用户绑定 Key 的积分，然后更新 MongoDB。
   ========================================================================= */

app.get(
  "/api/account/credits",
  requireAuth,
  apiRateLimit,
  async (req, res, next) => {
    try {
      const user = await getCurrentUser(req);

      if (!user || user.status !== "active") {
        return sendError(
          res,
          401,
          "账户不存在或已停用",
          "ACCOUNT_INVALID"
        );
      }

      const binding = await getActiveApiBindingForUser(user._id);
      const apiKey = decryptBindingKey(binding);

      const result = await getApiKeyCredits(apiKey);
      const currentCredits = Number(result.credits);

      if (!Number.isFinite(currentCredits) || currentCredits < 0) {
        return sendError(
          res,
          502,
          "GRSAI 返回的积分数据无效",
          "INVALID_PROVIDER_CREDITS"
        );
      }

      const before = Number(user.credits || 0);
      const now = new Date();

      user.credits = currentCredits;
      user.creditsSyncedAt = now;
      await user.save();

      binding.lastKnownCredits = currentCredits;
      binding.lastSyncAt = now;
      binding.lastError = "";
      await binding.save();

      // 余额变化只记录为同步差额，不冒充精确的单次调用消费。
      if (before !== currentCredits) {
        await CreditTransaction.create({
          userId: user._id,
          type: "balance_sync",
          amount: currentCredits - before,
          balanceBefore: before,
          balanceAfter: currentCredits,
          description: "同步 GRSAI API Key 实时积分余额",
          status: "success"
        });
      }

      res.setHeader("Cache-Control", "no-store");

      return res.json({
        ok: true,
        credits: currentCredits,
        syncedAt: now.toISOString(),
        stale: false
      });
    } catch (error) {
      // 上游暂时不可用时返回 MongoDB 中最后一次余额，
      // 不把查询失败误报成 0 积分。
      if (req.session?.userId) {
        try {
          const cachedUser = await User.findById(req.session.userId)
            .select("credits creditsSyncedAt status");

          if (cachedUser && cachedUser.status === "active") {
            return res.status(200).json({
              ok: true,
              credits: Number(cachedUser.credits || 0),
              syncedAt: cachedUser.creditsSyncedAt
                ? cachedUser.creditsSyncedAt.toISOString()
                : null,
              stale: true,
              warning: "当前无法连接积分服务，显示上次同步余额"
            });
          }
        } catch {
          // 保留原始错误，由统一错误处理中间件处理。
        }
      }

      next(error);
    }
  }
);

/* =========================================================================
   兑换码接口占位

   在确认 GRSAI updateAPIKeyInfo 的 credits 参数语义前，
   不执行兑换及额度修改。
   ========================================================================= */

app.post(
  "/api/credits/redeem",
  requireAuth,
  sameOriginGuard,
  (_req, res) => {
    return sendError(
      res,
      503,
      "积分兑换暂未开放。请先确认 GRSAI 修改 API Key 额度接口中 credits 的实际含义。",
      "REDEMPTION_NOT_CONFIGURED"
    );
  }
);

/* =========================================================================
   AI 对话代理

   请求示例：
   POST /api/ai/chat

   {
     "payload": {
       "model": "模型 ID",
       "messages": [],
       "temperature": 0.7,
       "stream": true
     }
   }

   前端不能提交 apiKey、baseUrl 或任意请求 URL。
   ========================================================================= */

app.post(
  "/api/ai/chat",
  requireAuth,
  apiRateLimit,
  sameOriginGuard,
  async (req, res, next) => {
    try {
      const user = await getCurrentUser(req);

      if (!user || user.status !== "active") {
        return sendError(
          res,
          401,
          "账户不存在或已停用",
          "ACCOUNT_INVALID"
        );
      }

      const payload = req.body?.payload;

      if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
        return sendError(
          res,
          400,
          "缺少有效的 payload",
          "INVALID_PAYLOAD"
        );
      }

      const model = safeString(payload.model, 200);
      const messages = payload.messages;

      if (!model) {
        return sendError(
          res,
          400,
          "缺少模型 ID",
          "MISSING_MODEL"
        );
      }

      if (!Array.isArray(messages) || messages.length < 1) {
        return sendError(
          res,
          400,
          "messages 必须是非空数组",
          "INVALID_MESSAGES"
        );
      }

      if (messages.length > 80) {
        return sendError(
          res,
          400,
          "单次请求消息数量过多",
          "TOO_MANY_MESSAGES"
        );
      }

      const safePayload = {
        model,
        messages,
        temperature: Number.isFinite(Number(payload.temperature))
          ? Math.max(0, Math.min(2, Number(payload.temperature)))
          : 0.7,
        stream: Boolean(payload.stream)
      };

      // 仅允许有限且已知的可选字段，避免传递浏览器任意配置。
      if (
        Number.isFinite(Number(payload.max_tokens)) &&
        Number(payload.max_tokens) > 0
      ) {
        safePayload.max_tokens = Math.min(
          100000,
          Math.floor(Number(payload.max_tokens))
        );
      }

      const binding = await getActiveApiBindingForUser(user._id);
      const apiKey = decryptBindingKey(binding);

      const controller = new AbortController();

      req.on("close", () => {
        if (!res.writableEnded) {
          controller.abort();
        }
      });

      const upstream = await aiFetch({
        apiKey,
        path: "/v1/chat/completions",
        method: "POST",
        body: safePayload,
        signal: controller.signal
      });

      res.status(upstream.status);

      const contentType =
        upstream.headers.get("content-type") ||
        "application/json";

      res.setHeader("Content-Type", contentType);
      res.setHeader("Cache-Control", "no-cache, no-store");
      res.setHeader("X-Accel-Buffering", "no");

      if (!upstream.ok) {
        const text = await upstream.text();
        return res.send(text.slice(0, 10000));
      }

      if (!upstream.body) {
        return res.end();
      }

      const reader = upstream.body.getReader();

      try {
        while (true) {
          const { done, value } = await reader.read();

          if (done) {
            break;
          }

          if (res.destroyed || res.writableEnded) {
            await reader.cancel().catch(() => {});
            break;
          }

          res.write(Buffer.from(value));
        }

        res.end();
      } catch (streamError) {
        if (!res.destroyed && !res.writableEnded) {
          console.error(
            "AI 流式响应转发失败：",
            streamError.message
          );
          res.end();
        }
      }

      user.totalChatRequests =
        Number(user.totalChatRequests || 0) + 1;

      user.lastSeenAt = new Date();

      await user.save().catch((error) => {
        console.error("更新对话统计失败：", error.message);
      });
    } catch (error) {
      if (res.headersSent) {
        return res.end();
      }

      next(error);
    }
  }
);

/* =========================================================================
   AI 绘图代理

   本路由只代理请求到固定的 GRSAI 端点。
   不接受浏览器传入的任意 URL。

   图像任务轮询接口后续应加入 API Task 数据归属验证。
   ========================================================================= */

app.post(
  "/api/ai/image",
  requireAuth,
  apiRateLimit,
  sameOriginGuard,
  async (req, res, next) => {
    try {
      const user = await getCurrentUser(req);

      if (!user || user.status !== "active") {
        return sendError(
          res,
          401,
          "账户不存在或已停用",
          "ACCOUNT_INVALID"
        );
      }

      const payload = req.body?.payload;

      if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
        return sendError(
          res,
          400,
          "缺少有效的绘图 payload",
          "INVALID_PAYLOAD"
        );
      }

      const model = safeString(payload.model, 200);
      const prompt = safeString(payload.prompt, 20000);

      if (!model || !prompt) {
        return sendError(
          res,
          400,
          "绘图模型和提示词不能为空",
          "MISSING_IMAGE_FIELDS"
        );
      }

      const safePayload = {
        model,
        prompt,
        shutProgress: false
      };

      if (typeof payload.aspectRatio === "string") {
        safePayload.aspectRatio = safeString(
          payload.aspectRatio,
          30
        );
      }

      if (typeof payload.imageSize === "string") {
        safePayload.imageSize = safeString(
          payload.imageSize,
          20
        );
      }

      if (typeof payload.quality === "string") {
        safePayload.quality = safeString(
          payload.quality,
          30
        );
      }

      if (typeof payload.background === "string") {
        safePayload.background = safeString(
          payload.background,
          30
        );
      }

      if (typeof payload.outputFormat === "string") {
        safePayload.outputFormat = safeString(
          payload.outputFormat,
          20
        );
      }

      if (Array.isArray(payload.urls)) {
        if (payload.urls.length > 8) {
          return sendError(
            res,
            400,
            "参考图片数量不能超过 8 张",
            "TOO_MANY_REFERENCE_IMAGES"
          );
        }

        safePayload.urls = payload.urls
          .filter((value) => typeof value === "string")
          .map((value) => safeString(value, 200000))
          .filter(Boolean);
      }

      const binding = await getActiveApiBindingForUser(user._id);
      const apiKey = decryptBindingKey(binding);

      const upstream = await aiFetch({
        apiKey,
        path: "/v1/api/generate",
        method: "POST",
        body: safePayload
      });

      const contentType =
        upstream.headers.get("content-type") ||
        "application/json";

      res.status(upstream.status);
      res.setHeader("Content-Type", contentType);
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("X-Accel-Buffering", "no");

      if (!upstream.body) {
        return res.end();
      }

      const reader = upstream.body.getReader();

      try {
        while (true) {
          const { done, value } = await reader.read();

          if (done) break;

          if (res.destroyed || res.writableEnded) {
            await reader.cancel().catch(() => {});
            break;
          }

          res.write(Buffer.from(value));
        }

        res.end();
      } catch (streamError) {
        if (!res.destroyed && !res.writableEnded) {
          console.error(
            "绘图响应转发失败：",
            streamError.message
          );
          res.end();
        }
      }

      user.totalImageRequests =
        Number(user.totalImageRequests || 0) + 1;

      user.lastSeenAt = new Date();

      await user.save().catch((error) => {
        console.error("更新绘图统计失败：", error.message);
      });
    } catch (error) {
      if (res.headersSent) {
        return res.end();
      }

      next(error);
    }
  }
);

/* =========================================================================
   注销账户与删除专属 API Key
   ========================================================================= */

app.post(
  "/api/account/delete",
  requireAuth,
  sameOriginGuard,
  async (req, res, next) => {
    try {
      const user = await User.findById(req.session.userId)
        .select("+passwordHash");

      if (!user || user.status !== "active") {
        return sendError(
          res,
          401,
          "账户不存在或已停用",
          "ACCOUNT_INVALID"
        );
      }

      const password = String(req.body?.password || "");
      const confirmation = safeString(
        req.body?.confirmation,
        50
      );

      if (!password || confirmation !== "确认注销") {
        return sendError(
          res,
          400,
          "请填写当前密码并输入“确认注销”",
          "DELETE_CONFIRMATION_REQUIRED"
        );
      }

      const passwordOk = await bcrypt.compare(
        password,
        user.passwordHash
      );

      if (!passwordOk) {
        return sendError(
          res,
          401,
          "当前密码不正确",
          "INVALID_PASSWORD"
        );
      }

      const binding = await ApiBinding.findOne({
        userId: user._id
      }).select("+encryptedKey.ciphertext +encryptedKey.iv +encryptedKey.authTag");

      user.status = "deleting";
      await user.save();

      if (binding && binding.status !== "deleted") {
        try {
          const apiKey = decryptBindingKey(binding);
          await deleteUserApiKey(apiKey);

          binding.status = "deleted";
          binding.lastError = "";
          await binding.save();
        } catch (error) {
          binding.status = "delete_failed";
          binding.lastError = safeString(error.message, 1000);
          await binding.save();

          // 不删除仍可能有效的 Key 记录，以便重试和人工排查。
          user.status = "active";
          await user.save();

          return sendError(
            res,
            502,
            "GRSAI API Key 删除失败，账户暂未注销。请稍后重试或联系管理员。",
            "PROVIDER_KEY_DELETE_FAILED"
          );
        }
      }

      const userId = user._id;

      await Promise.all([
        CreditTransaction.deleteMany({ userId }),
        UserPreference.deleteMany({ ownerId: userId }),
        ApiBinding.deleteMany({ userId })
      ]);

      user.status = "deleted";
      user.deletedAt = new Date();
      user.username = `deleted_${user.uid}_${Date.now()}`;
      user.normalizedUsername = `deleted_${user.uid}_${Date.now()}`;
      user.passwordHash = await bcrypt.hash(
        crypto.randomBytes(32).toString("hex"),
        Number(process.env.BCRYPT_ROUNDS || 12)
      );
      user.nickname = "";
      user.credits = 0;
      user.creditsSyncedAt = null;
      await user.save();

      await new Promise((resolve) => {
        req.session.destroy(() => resolve());
      });

      res.clearCookie("pai.sid", {
        httpOnly: true,
        secure: isProduction,
        sameSite: "lax"
      });

      return res.json({
        ok: true,
        message: "账户已注销，绑定的 API Key 已请求删除"
      });
    } catch (error) {
      next(error);
    }
  }
);
const MAX_LIBRARY_BYTES = {
  templates: 2 * 1024 * 1024,
  assets: 8 * 1024 * 1024
};

const isRecord = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);

const validLibraryId = (value) =>
  typeof value === "string" && /^[A-Za-z0-9_-]{1,150}$/.test(value);

const validLibraryText = (value, max) =>
  typeof value === "string" && value.length <= max;

function validLibrarySnapshot(scope, value) {
  if (!isRecord(value) || value.version !== 1) return false;

  if (scope === "templates") {
    if (
      !Array.isArray(value.templates) || value.templates.length > 300 ||
      !Array.isArray(value.favorites) || value.favorites.length > 330 ||
      !Array.isArray(value.usage) || value.usage.length > 330
    ) return false;

    const ids = new Set();

    for (const item of value.templates) {
      if (
        !isRecord(item) ||
        !validLibraryId(item.id) ||
        item.id.startsWith("builtin-") ||
        ids.has(item.id) ||
        !["chat", "image", "parallel"].includes(item.category) ||
        !validLibraryText(item.title, 100) || !item.title.trim() ||
        !validLibraryText(item.content, 30000) || !item.content.trim()
      ) return false;

      ids.add(item.id);
    }

    return value.favorites.every(validLibraryId) &&
      value.usage.every((item) =>
        isRecord(item) &&
        validLibraryId(item.id) &&
        Number.isSafeInteger(item.count) &&
        item.count >= 0
      );
  }

  if (!Array.isArray(value.records) || value.records.length > 500) {
    return false;
  }

  const keys = new Set();

  return value.records.every((item) => {
    if (
      !isRecord(item) || !validLibraryId(item.id) ||
      !["chat", "image", "parallel"].includes(item.type) ||
      !validLibraryText(item.title, 180) ||
      !isRecord(item.data) || item.data.id !== item.id
    ) return false;

    const key = `${item.type}:${item.id}`;
    if (keys.has(key)) return false;
    keys.add(key);

    const data = item.data;

    if (item.type === "chat") {
      return validLibraryText(data.title, 200) &&
        Array.isArray(data.messages) &&
        data.messages.every((message) =>
          isRecord(message) &&
          ["user", "assistant"].includes(message.role) &&
          validLibraryText(message.text, 1_000_000) &&
          (message.images === undefined ||
            (Array.isArray(message.images) &&
              message.images.length <= 4 &&
              message.images.every((image) =>
                isRecord(image) && typeof image.url === "string"
              )))
        );
    }

    if (item.type === "parallel") {
      return validLibraryText(data.question, 50_000) &&
        Array.isArray(data.answers) &&
        data.answers.length <= 5 &&
        data.answers.every((answer) =>
          isRecord(answer) && validLibraryText(answer.text, 1_000_000)
        );
    }

    return typeof data.url === "string" &&
      /^(https:\/\/|data:image\/(?:png|jpeg|webp);base64,)/i.test(data.url);
  });
}

function emptyLibrary(scope) {
  return scope === "templates"
    ? { version: 1, revision: 0, templates: [], favorites: [], usage: [] }
    : { version: 1, records: [] };
}

for (const scope of ["templates", "assets"]) {
  const route = `/api/library/${scope}`;

  app.get(route, requireAuth, apiRateLimit, async (req, res, next) => {
    try {
      const user = await getCurrentUser(req);
      if (!user || user.status !== "active") {
        return sendError(res, 401, "账户不可用", "ACCOUNT_INVALID");
      }

      const row = await LibrarySnapshot
        .findById(`${user._id}:${scope}`)
        .lean();

      res.setHeader("Cache-Control", "no-store");
      return res.json({
        ok: true,
        revision: row?.revision ?? 0,
        library: row ? JSON.parse(row.json) : emptyLibrary(scope)
      });
    } catch (error) {
      next(error);
    }
  });

  app.put(
    route,
    requireAuth,
    apiRateLimit,
    sameOriginGuard,
    async (req, res, next) => {
      try {
        const user = await getCurrentUser(req);
        if (!user || user.status !== "active") {
          return sendError(res, 401, "账户不可用", "ACCOUNT_INVALID");
        }

        if (!req.is("application/json")) {
          return sendError(res, 415, "只接受 JSON", "INVALID_CONTENT_TYPE");
        }

        const { expectedRevision, library } = req.body ?? {};
        if (
          !Number.isSafeInteger(expectedRevision) ||
          expectedRevision < 0 ||
          expectedRevision >= Number.MAX_SAFE_INTEGER ||
          !validLibrarySnapshot(scope, library)
        ) {
          return sendError(res, 400, "同步数据格式无效", "INVALID_LIBRARY");
        }

        const json = JSON.stringify(library);
        if (Buffer.byteLength(json, "utf8") > MAX_LIBRARY_BYTES[scope]) {
          return sendError(res, 413, "云端快照超过大小上限", "LIBRARY_TOO_LARGE");
        }

        const _id = `${user._id}:${scope}`;
        const conflict = () =>
          sendError(res, 409, "云端版本已变化，请先核对云端数据", "LIBRARY_CONFLICT");

        if (expectedRevision === 0) {
          try {
            await LibrarySnapshot.create({ _id, revision: 1, json });
          } catch (error) {
            if (error?.code === 11000) return conflict();
            throw error;
          }
        } else {
          const result = await LibrarySnapshot.updateOne(
            { _id, revision: expectedRevision },
            { $set: { json }, $inc: { revision: 1 } }
          );

          if (result.matchedCount !== 1) return conflict();
        }

        res.setHeader("Cache-Control", "no-store");
        return res.json({ ok: true, revision: expectedRevision + 1 });
      } catch (error) {
        next(error);
      }
    }
  );
}

/* =========================================================================
   静态网页
   ========================================================================= */

app.use(
  express.static(publicDir, {
    index: "index.html",
    maxAge: isProduction ? "1h" : 0,
    etag: true,
    dotfiles: "deny"
  })
);

app.get("/", (_req, res) => {
  res.sendFile(path.join(publicDir, "index.html"));
});

/* =========================================================================
   404 与统一错误处理
   ========================================================================= */

app.use("/api", (_req, res) => {
  return sendError(res, 404, "未找到此 API 路由", "API_NOT_FOUND");
});

app.use((_req, res) => {
  return res.status(404).send("页面不存在");
});

app.use((error, req, res, _next) => {
  console.error(
    `${req.method} ${req.path} 错误：`,
    error?.stack || error?.message || error
  );

  if (res.headersSent) {
    return res.end();
  }

  const message =
    isProduction
      ? "服务器暂时无法处理请求，请稍后重试"
      : safeString(error?.message || "未知错误", 1000);

  return sendError(res, 500, message, "INTERNAL_ERROR");
});

/* =========================================================================
   启动服务
   ========================================================================= */

async function startServer() {
  await connectDatabase();

  app.listen(port, "0.0.0.0", () => {
    console.log(`Parallel AI Studio 正在监听端口 ${port}`);
  });
}

startServer().catch((error) => {
  console.error("服务器启动失败：", error.message);
  process.exitCode = 1;
});
