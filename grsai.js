import crypto from "node:crypto";

/* =========================================================================
   配置与基础工具
   ========================================================================= */

function requiredEnv(name) {
  const value = process.env[name];

  if (!value || !value.trim()) {
    throw new Error(`缺少 Render 环境变量 ${name}`);
  }

  return value.trim();
}

function normalizeBaseUrl(value) {
  return String(value || "").trim().replace(/\/+$/, "");
}

function parseJson(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function getManagementBaseUrl() {
  return normalizeBaseUrl(requiredEnv("GRSAI_MANAGEMENT_URL"));
}

function getAiBaseUrl() {
  return normalizeBaseUrl(
    process.env.GRSAI_API_URL || "https://grsaiapi.com"
  );
}

function getManagementToken() {
  return requiredEnv("GRSAI_TOKEN");
}

function getFetchTimeoutMs() {
  const parsed = Number(process.env.GRSAI_TIMEOUT_MS || 30000);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 30000;
}

function isSuccessResponse(result) {
  // 目前按你提供的文档约定 code === 0 为成功。
  return result && Number(result.code) === 0;
}

function providerError(result, fallback = "GRSAI 接口调用失败") {
  return (
    result?.msg ||
    result?.message ||
    result?.error?.message ||
    fallback
  );
}

/**
 * 向 GRSAI 管理接口发送 JSON 请求。
 *
 * @param {string} path 例如 /client/openapi/createAPIKey
 * @param {object} payload 请求参数
 * @returns {Promise<object>}
 */
async function managementPost(path, payload) {
  const baseUrl = getManagementBaseUrl();
  const url = `${baseUrl}${path.startsWith("/") ? path : `/${path}`}`;

  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(),
    getFetchTimeoutMs()
  );

  try {
    const response = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json"
      },
      body: JSON.stringify(payload),
      signal: controller.signal
    });

    const text = await response.text();
    const result = parseJson(text);

    if (!response.ok) {
      throw new Error(
        `GRSAI 管理接口 HTTP ${response.status}: ${
          providerError(result, text.slice(0, 300))
        }`
      );
    }

    if (!result || typeof result !== "object") {
      throw new Error("GRSAI 管理接口返回了无法解析的 JSON");
    }

    if (!isSuccessResponse(result)) {
      throw new Error(providerError(result));
    }

    return result;
  } catch (error) {
    if (error.name === "AbortError") {
      throw new Error("GRSAI 管理接口请求超时");
    }

    throw error;
  } finally {
    clearTimeout(timer);
  }
}

/* =========================================================================
   API Key 加密

   Render 环境变量 API_ENCRYPTION_KEY：
   应为 32 字节随机密钥的 Base64 编码。

   加密结构可保存到 database.js 中的 encryptedKey 字段。
   ========================================================================= */

function getEncryptionKey() {
  const raw = requiredEnv("API_ENCRYPTION_KEY");

  let key;

  try {
    key = Buffer.from(raw, "base64");
  } catch {
    throw new Error("API_ENCRYPTION_KEY 必须是 Base64 格式");
  }

  if (key.length !== 32) {
    throw new Error(
      "API_ENCRYPTION_KEY 解码后必须正好为 32 字节"
    );
  }

  return key;
}

/**
 * 加密用户 API Key。
 *
 * @param {string} apiKey
 * @returns {{ ciphertext: string, iv: string, authTag: string, version: number }}
 */
export function encryptApiKey(apiKey) {
  if (typeof apiKey !== "string" || !apiKey.trim()) {
    throw new Error("不能加密空 API Key");
  }

  const key = getEncryptionKey();
  const iv = crypto.randomBytes(12);

  const cipher = crypto.createCipheriv(
    "aes-256-gcm",
    key,
    iv
  );

  const ciphertext = Buffer.concat([
    cipher.update(apiKey.trim(), "utf8"),
    cipher.final()
  ]);

  return {
    ciphertext: ciphertext.toString("base64"),
    iv: iv.toString("base64"),
    authTag: cipher.getAuthTag().toString("base64"),
    version: 1
  };
}

/**
 * 解密用户 API Key。
 *
 * @param {{ ciphertext: string, iv: string, authTag: string }} encrypted
 * @returns {string}
 */
export function decryptApiKey(encrypted) {
  if (
    !encrypted ||
    !encrypted.ciphertext ||
    !encrypted.iv ||
    !encrypted.authTag
  ) {
    throw new Error("API Key 加密数据不完整");
  }

  const key = getEncryptionKey();
  const iv = Buffer.from(encrypted.iv, "base64");
  const authTag = Buffer.from(encrypted.authTag, "base64");
  const ciphertext = Buffer.from(encrypted.ciphertext, "base64");

  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    iv
  );

  decipher.setAuthTag(authTag);

  try {
    return Buffer.concat([
      decipher.update(ciphertext),
      decipher.final()
    ]).toString("utf8");
  } catch {
    throw new Error(
      "API Key 解密失败，请检查 API_ENCRYPTION_KEY 是否与原密钥一致"
    );
  }
}

/* =========================================================================
   GRSAI 管理 API：创建、删除、查询积分、修改额度
   ========================================================================= */

/**
 * 为用户创建限制额度 API Key。
 *
 * 返回值中的 key 仅供服务端加密后写入 MongoDB，
 * 不应从路由接口返回给浏览器。
 */
export async function createUserApiKey({
  uid,
  credits,
  expireTime
}) {
  const initialCredits = Number(credits);
  const parsedUid = String(uid || "").trim();

  if (!parsedUid) {
    throw new Error("创建用户 API Key 时缺少 uid");
  }

  if (!Number.isFinite(initialCredits) || initialCredits < 0) {
    throw new Error("初始积分额度无效");
  }

  const configuredExpireTime = Number(
    expireTime ?? process.env.GRSAI_KEY_EXPIRE_TIME
  );

  if (
    !Number.isFinite(configuredExpireTime) ||
    configuredExpireTime < 0
  ) {
    throw new Error("GRSAI API Key 到期时间配置无效");
  }

  const result = await managementPost(
    "/client/openapi/createAPIKey",
    {
      token: getManagementToken(),
      type: 1,
      name: `ParallelAI-${parsedUid}`,
      credits: initialCredits,
      expireTime: configuredExpireTime
    }
  );

  const data = result.data || {};

  if (!data.id || !data.key) {
    throw new Error(
      "GRSAI 创建 API Key 的响应缺少 data.id 或 data.key"
    );
  }

  return {
    id: String(data.id),
    key: String(data.key),
    name: String(data.name || `ParallelAI-${parsedUid}`),
    credits: Number(data.credits ?? initialCredits),
    expireTime: Number(data.expireTime ?? configuredExpireTime),
    createTime: Number(data.createTime || 0)
  };
}

/**
 * 删除用户绑定的 API Key。
 *
 * 删除成功后，调用者应更新 MongoDB 的 ApiBinding 状态。
 */
export async function deleteUserApiKey(apiKey) {
  if (typeof apiKey !== "string" || !apiKey.trim()) {
    throw new Error("删除 API Key 时缺少 apiKey");
  }

  return managementPost(
    "/client/openapi/deleteAPIKey",
    {
      token: getManagementToken(),
      apiKey: apiKey.trim()
    }
  );
}

/**
 * 查询用户绑定 API Key 的剩余积分。
 *
 * 当前按常见接口形式提交 { token, apiKey }。
 * 如果 GRSAI 文档规定不同的请求体，请在正式部署前按文档修正。
 */
export async function getApiKeyCredits(apiKey) {
  if (typeof apiKey !== "string" || !apiKey.trim()) {
    throw new Error("查询 API Key 积分时缺少 apiKey");
  }

  const result = await managementPost(
    "/client/openapi/getAPIKeyCredits",
    {
      token: getManagementToken(),
      apiKey: apiKey.trim()
    }
  );

  const credits = Number(result.data?.credits);

  if (!Number.isFinite(credits) || credits < 0) {
    throw new Error(
      "GRSAI 积分查询响应中没有有效的 data.credits"
    );
  }

  return {
    credits,
    raw: result
  };
}

/**
 * 查询 GRSAI 管理账户积分。
 *
 * 只有在 getCredits 的请求参数与管理接口 Host 已确认后使用。
 * 当前按常见形式提交 { token }。
 */
export async function getProviderAccountCredits() {
  const result = await managementPost(
    "/client/openapi/getCredits",
    {
      token: getManagementToken()
    }
  );

  const credits = Number(result.data?.credits);

  if (!Number.isFinite(credits) || credits < 0) {
    throw new Error(
      "GRSAI 账户积分查询响应中没有有效的 data.credits"
    );
  }

  return {
    credits,
    raw: result
  };
}

/**
 * 修改用户 API Key 信息或额度。
 *
 * 安全保护：默认关闭。
 * 只有确认 GRSAI updateAPIKeyInfo 中 credits 的实际含义后，
 * 才能在 Render 设置 ENABLE_CREDIT_MODIFICATION=true。
 *
 * 注意：
 * credits 可能表示“当前余额”“额度上限”或“增加值”，
 * 在服务商确认前不能将它作为安全的充值实现使用。
 */
export async function updateUserApiKey({
  apiKey,
  credits,
  expireTime,
  name
}) {
  if (process.env.ENABLE_CREDIT_MODIFICATION !== "true") {
    throw new Error(
      "API Key 额度修改功能尚未启用，请先确认 GRSAI credits 参数语义"
    );
  }

  if (typeof apiKey !== "string" || !apiKey.trim()) {
    throw new Error("更新 API Key 时缺少 apiKey");
  }

  const payload = {
    token: getManagementToken(),
    apiKey: apiKey.trim()
  };

  if (name !== undefined) {
    payload.name = String(name).trim();
  }

  if (credits !== undefined) {
    const parsedCredits = Number(credits);

    if (!Number.isFinite(parsedCredits) || parsedCredits < 0) {
      throw new Error("更新额度时 credits 必须是非负数字");
    }

    payload.type = 1;
    payload.credits = parsedCredits;
  }

  if (expireTime !== undefined) {
    const parsedExpireTime = Number(expireTime);

    if (
      !Number.isFinite(parsedExpireTime) ||
      parsedExpireTime < 0
    ) {
      throw new Error("更新 API Key 时 expireTime 无效");
    }

    payload.expireTime = parsedExpireTime;
  }

  return managementPost(
    "/client/openapi/updateAPIKeyInfo",
    payload
  );
}

/* =========================================================================
   GRSAI 模型调用：服务端代理
   ========================================================================= */

/**
 * 使用用户专属 API Key 调用模型接口。
 *
 * baseUrl 仅使用服务器配置中的 GRSAI_API_URL，
 * 不接受浏览器传入的任意 API 地址，避免 SSRF 风险。
 */
export async function aiFetch({
  apiKey,
  path,
  method = "POST",
  body,
  signal,
  headers = {}
}) {
  if (typeof apiKey !== "string" || !apiKey.trim()) {
    throw new Error("AI 请求缺少用户专属 API Key");
  }

  if (typeof path !== "string" || !path.startsWith("/")) {
    throw new Error("AI API 路径必须以 / 开头");
  }

  const baseUrl = getAiBaseUrl();
  const url = `${baseUrl}${path}`;

  const controller = new AbortController();
  const timeout = setTimeout(
    () => controller.abort(),
    getFetchTimeoutMs()
  );

  const abortFromCaller = () => controller.abort();

  if (signal) {
    if (signal.aborted) {
      controller.abort();
    } else {
      signal.addEventListener("abort", abortFromCaller, {
        once: true
      });
    }
  }

  try {
    const response = await fetch(url, {
      method,
      headers: {
        Accept: "application/json, text/event-stream, text/plain",
        Authorization: `Bearer ${apiKey.trim()}`,
        ...(body === undefined
          ? {}
          : { "Content-Type": "application/json" }),
        ...headers
      },
      body:
        body === undefined
          ? undefined
          : typeof body === "string"
            ? body
            : JSON.stringify(body),
      signal: controller.signal
    });

    return response;
  } catch (error) {
    if (error.name === "AbortError") {
      throw new Error("GRSAI 模型请求超时或已取消");
    }

    throw error;
  } finally {
    clearTimeout(timeout);

    if (signal) {
      signal.removeEventListener("abort", abortFromCaller);
    }
  }
}

/**
 * 查询模型状态。
 * model 参数必须在服务端进行长度限制。
 */
export async function getModelStatus(model) {
  const modelId = String(model || "").trim();

  if (!modelId || modelId.length > 200) {
    throw new Error("model 参数无效");
  }

  const baseUrl = getAiBaseUrl();
  const url =
    `${baseUrl}/client/common/getModelStatus` +
    `?model=${encodeURIComponent(modelId)}`;

  const controller = new AbortController();
  const timeout = setTimeout(
    () => controller.abort(),
    getFetchTimeoutMs()
  );

  try {
    const response = await fetch(url, {
      method: "GET",
      headers: {
        Accept: "application/json"
      },
      signal: controller.signal
    });

    const text = await response.text();
    const result = parseJson(text);

    if (!response.ok) {
      throw new Error(
        `模型状态查询失败：HTTP ${response.status}`
      );
    }

    if (!result || typeof result !== "object") {
      throw new Error("模型状态接口返回内容无法解析");
    }

    return result;
  } catch (error) {
    if (error.name === "AbortError") {
      throw new Error("模型状态查询超时");
    }

    throw error;
  } finally {
    clearTimeout(timeout);
  }
}

/* =========================================================================
   供路由层使用的响应处理工具
   ========================================================================= */

/**
 * 从服务商返回文本中解析 JSON；
 * 解析失败时返回 null。
 */
export function tryParseProviderJson(text) {
  return parseJson(text);
}

/**
 * 将服务商的错误响应转换为适合前端显示的信息。
 * 不要把响应里的 token、完整 API Key 或敏感调试信息传给用户。
 */
export function getSafeProviderError(result, fallback) {
  const message = providerError(result, fallback || "上游服务请求失败");
  return String(message).slice(0, 500);
}
