import mongoose from "mongoose";

const { Schema } = mongoose;

let connectionPromise = null;

/* =========================================================================
   MongoDB 连接
   ========================================================================= */

export async function connectDatabase() {
  if (mongoose.connection.readyState === 1) {
    return mongoose.connection;
  }

  if (connectionPromise) {
    return connectionPromise;
  }

  const uri = process.env.MONGODB_URI;

  if (!uri) {
    throw new Error("缺少 Render 环境变量 MONGODB_URI");
  }

  const databaseName =
    process.env.MONGODB_DB_NAME || "parallel_ai_studio";

  connectionPromise = mongoose
    .connect(uri, {
      dbName: databaseName,
      serverSelectionTimeoutMS: 15000,
      connectTimeoutMS: 15000,
      maxPoolSize: 20,
      minPoolSize: 0,
      autoIndex: process.env.NODE_ENV !== "production"
    })
    .then(() => {
      console.log(`MongoDB 已连接，数据库：${databaseName}`);
      return mongoose.connection;
    })
    .catch((error) => {
      connectionPromise = null;
      console.error("MongoDB 连接失败：", error.message);
      throw error;
    });

  return connectionPromise;
}

/* =========================================================================
   用户账户
   ========================================================================= */

const userSchema = new Schema(
  {
    uid: {
      type: Number,
      unique: true,
      index: true
    },

    username: {
      type: String,
      required: true,
      trim: true,
      minlength: 3,
      maxlength: 32
    },

    normalizedUsername: {
      type: String,
      required: true,
      unique: true,
      index: true,
      lowercase: true,
      trim: true
    },

    nickname: {
      type: String,
      default: "",
      trim: true,
      maxlength: 50
    },

    passwordHash: {
      type: String,
      required: true,
      select: false
    },

    role: {
      type: String,
      enum: ["user", "admin"],
      default: "user",
      index: true
    },

    status: {
      type: String,
      enum: ["pending", "active", "suspended", "deleting", "deleted"],
      default: "pending",
      index: true
    },

    credits: {
      type: Number,
      default: 0,
      min: 0
    },

    creditsSyncedAt: {
      type: Date,
      default: null
    },

    totalRedeemed: {
      type: Number,
      default: 0,
      min: 0
    },

    totalChatRequests: {
      type: Number,
      default: 0,
      min: 0
    },

    totalImageRequests: {
      type: Number,
      default: 0,
      min: 0
    },

    totalParallelRequests: {
      type: Number,
      default: 0,
      min: 0
    },

    lastLoginAt: {
      type: Date,
      default: null
    },

    lastSeenAt: {
      type: Date,
      default: null
    },

    deletedAt: {
      type: Date,
      default: null
    }
  },
  {
    timestamps: true,
    versionKey: false
  }
);

userSchema.index({ status: 1, createdAt: -1 });
userSchema.index({ role: 1, status: 1 });

/* =========================================================================
   服务商 API 绑定

   encryptedKey 保存经过 AES-256-GCM 加密的 API Key。
   真实 API Key 不应以明文形式保存或返回给浏览器。
   ========================================================================= */

const apiBindingSchema = new Schema(
  {
    userId: {
      type: Schema.Types.ObjectId,
      ref: "User",
      required: true,
      unique: true,
      index: true
    },

    provider: {
      type: String,
      required: true,
      default: "grsai"
    },

    providerKeyId: {
      type: String,
      required: true,
      unique: true,
      index: true
    },

    keyName: {
      type: String,
      required: true,
      trim: true,
      maxlength: 100
    },

    encryptedKey: {
      ciphertext: {
        type: String,
        required: true,
        select: false
      },
      iv: {
        type: String,
        required: true,
        select: false
      },
      authTag: {
        type: String,
        required: true,
        select: false
      },
      version: {
        type: Number,
        default: 1
      }
    },

    type: {
      type: Number,
      enum: [0, 1],
      default: 1
    },

    status: {
      type: String,
      enum: [
        "creating",
        "active",
        "suspended",
        "deleting",
        "delete_failed",
        "deleted"
      ],
      default: "creating",
      index: true
    },

    lastKnownCredits: {
      type: Number,
      default: 0,
      min: 0
    },

    lastSyncAt: {
      type: Date,
      default: null
    },

    expireTime: {
      type: Number,
      default: 0
    },

    lastError: {
      type: String,
      default: "",
      maxlength: 1000
    }
  },
  {
    timestamps: true,
    versionKey: false
  }
);

apiBindingSchema.index({ status: 1, updatedAt: 1 });

/* =========================================================================
   兑换码
   ========================================================================= */

const redemptionCodeSchema = new Schema(
  {
    // 数据库只保存兑换码摘要，不保存可直接兑换的明文。
    codeHash: {
      type: String,
      required: true,
      unique: true,
      select: false
    },

    maskedCode: {
      type: String,
      required: true,
      maxlength: 50
    },

    credits: {
      type: Number,
      required: true,
      min: 1
    },

    status: {
      type: String,
      enum: ["unused", "reserved", "used", "disabled", "expired"],
      default: "unused",
      index: true
    },

    batchId: {
      type: String,
      default: "",
      index: true,
      maxlength: 100
    },

    remark: {
      type: String,
      default: "",
      maxlength: 300
    },

    createdBy: {
      type: Schema.Types.ObjectId,
      ref: "User",
      default: null
    },

    usedBy: {
      type: Schema.Types.ObjectId,
      ref: "User",
      default: null,
      index: true
    },

    usedAt: {
      type: Date,
      default: null
    },

    reservedBy: {
      type: Schema.Types.ObjectId,
      ref: "User",
      default: null
    },

    reservedAt: {
      type: Date,
      default: null
    },

    expiresAt: {
      type: Date,
      default: null,
      index: true
    }
  },
  {
    timestamps: true,
    versionKey: false
  }
);

redemptionCodeSchema.index({ status: 1, expiresAt: 1 });
redemptionCodeSchema.index({ batchId: 1, createdAt: -1 });

/* =========================================================================
   兑换订单

   用于跟踪 MongoDB 与服务商之间可能出现的异步或失败状态。
   ========================================================================= */

const redemptionOrderSchema = new Schema(
  {
    orderId: {
      type: String,
      required: true,
      unique: true,
      index: true
    },

    userId: {
      type: Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true
    },

    redemptionCodeId: {
      type: Schema.Types.ObjectId,
      ref: "RedemptionCode",
      required: true,
      index: true
    },

    credits: {
      type: Number,
      required: true,
      min: 1
    },

    status: {
      type: String,
      enum: [
        "pending",
        "processing",
        "succeeded",
        "failed",
        "review",
        "cancelled"
      ],
      default: "pending",
      index: true
    },

    providerMessage: {
      type: String,
      default: "",
      maxlength: 1000
    },

    startedAt: {
      type: Date,
      default: null
    },

    completedAt: {
      type: Date,
      default: null
    }
  },
  {
    timestamps: true,
    versionKey: false
  }
);

redemptionOrderSchema.index({ userId: 1, createdAt: -1 });
redemptionOrderSchema.index({ status: 1, createdAt: 1 });

/* =========================================================================
   积分流水
   ========================================================================= */

const creditTransactionSchema = new Schema(
  {
    userId: {
      type: Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true
    },

    type: {
      type: String,
      enum: [
        "register_bonus",
        "redeem",
        "chat_usage",
        "image_usage",
        "parallel_usage",
        "admin_adjustment",
        "balance_sync",
        "refund"
      ],
      required: true,
      index: true
    },

    amount: {
      type: Number,
      required: true
    },

    balanceBefore: {
      type: Number,
      default: null
    },

    balanceAfter: {
      type: Number,
      default: null
    },

    orderId: {
      type: String,
      default: "",
      index: true
    },

    description: {
      type: String,
      default: "",
      maxlength: 500
    },

    status: {
      type: String,
      enum: ["pending", "success", "failed", "review"],
      default: "success",
      index: true
    },

    metadata: {
      type: Schema.Types.Mixed,
      default: {}
    }
  },
  {
    timestamps: true,
    versionKey: false
  }
);

creditTransactionSchema.index({ userId: 1, createdAt: -1 });
creditTransactionSchema.index({ type: 1, createdAt: -1 });

/* =========================================================================
   云端对话

   每个用户只能读取自己的对话。服务端查询时必须同时检查 userId。
   ========================================================================= */

const conversationSchema = new Schema(
  {
    ownerId: {
      type: Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true
    },

    conversationId: {
      type: String,
      required: true
    },

    title: {
      type: String,
      default: "新对话",
      maxlength: 200
    },

    messages: {
      type: [Schema.Types.Mixed],
      default: []
    },

    updatedAtClient: {
      type: Date,
      default: null
    }
  },
  {
    timestamps: true,
    versionKey: false
  }
);

conversationSchema.index(
  { ownerId: 1, conversationId: 1 },
  { unique: true }
);

conversationSchema.index({ ownerId: 1, updatedAt: -1 });

/* =========================================================================
   云端图片画廊
   ========================================================================= */

const galleryItemSchema = new Schema(
  {
    ownerId: {
      type: Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true
    },

    itemId: {
      type: String,
      required: true
    },

    url: {
      type: String,
      default: "",
      maxlength: 1000000
    },

    assetId: {
      type: Schema.Types.ObjectId,
      default: null
    },

    prompt: {
      type: String,
      default: "",
      maxlength: 20000
    },

    modelId: {
      type: String,
      default: "",
      maxlength: 200
    },

    modelDisplay: {
      type: String,
      default: "",
      maxlength: 200
    },

    ratio: {
      type: String,
      default: "",
      maxlength: 30
    },

    favorite: {
      type: Boolean,
      default: false
    },

    metadata: {
      type: Schema.Types.Mixed,
      default: {}
    }
  },
  {
    timestamps: true,
    versionKey: false
  }
);

galleryItemSchema.index(
  { ownerId: 1, itemId: 1 },
  { unique: true }
);

galleryItemSchema.index({ ownerId: 1, createdAt: -1 });

/* =========================================================================
   用户提示词模板
   ========================================================================= */

const promptSchema = new Schema(
  {
    ownerId: {
      type: Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true
    },

    promptId: {
      type: String,
      required: true
    },

    category: {
      type: String,
      enum: ["chat", "image"],
      default: "chat",
      index: true
    },

    title: {
      type: String,
      required: true,
      trim: true,
      maxlength: 200
    },

    content: {
      type: String,
      required: true,
      maxlength: 20000
    }
  },
  {
    timestamps: true,
    versionKey: false
  }
);

promptSchema.index(
  { ownerId: 1, promptId: 1 },
  { unique: true }
);

promptSchema.index({ ownerId: 1, category: 1, updatedAt: -1 });

/* =========================================================================
   用户偏好设置
   ========================================================================= */

const preferenceSchema = new Schema(
  {
    ownerId: {
      type: Schema.Types.ObjectId,
      ref: "User",
      required: true,
      unique: true,
      index: true
    },

    theme: {
      type: String,
      enum: ["obsidian", "aurora", "emerald", "porcelain"],
      default: "obsidian"
    },

    activeNodeUrl: {
      type: String,
      default: "https://grsaiapi.com",
      maxlength: 500
    },

    chatParams: {
      type: Schema.Types.Mixed,
      default: {}
    },

    selectedChatModel: {
      type: String,
      default: "gpt-6.3-astra",
      maxlength: 200
    },

    selectedImageModel: {
      type: String,
      default: "nano-banana-pro",
      maxlength: 200
    },

    systemPrompt: {
      type: String,
      default: "你是一位专业、清晰、可靠的 AI 助手。回答准确精炼，善用结构化 Markdown 与清晰的代码示例。",
      maxlength: 10000
    }
  },
  {
    timestamps: true,
    versionKey: false
  }
);

/* =========================================================================
   管理员可修改的系统设置
   ========================================================================= */

const systemSettingSchema = new Schema(
  {
    key: {
      type: String,
      required: true,
      unique: true,
      index: true
    },

    value: {
      type: Schema.Types.Mixed,
      default: null
    },

    updatedBy: {
      type: Schema.Types.ObjectId,
      ref: "User",
      default: null
    }
  },
  {
    timestamps: true,
    versionKey: false
  }
);

/* =========================================================================
   API 异步任务记录
   ========================================================================= */

const apiTaskSchema = new Schema(
  {
    ownerId: {
      type: Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true
    },

    taskId: {
      type: String,
      required: true
    },

    type: {
      type: String,
      enum: ["image", "chat"],
      default: "image"
    },

    modelId: {
      type: String,
      default: "",
      maxlength: 200
    },

    status: {
      type: String,
      enum: ["queued", "running", "succeeded", "failed", "cancelled"],
      default: "queued",
      index: true
    },

    progress: {
      type: Number,
      default: 0,
      min: 0,
      max: 100
    },

    result: {
      type: Schema.Types.Mixed,
      default: null
    },

    errorMessage: {
      type: String,
      default: "",
      maxlength: 2000
    },

    expiresAt: {
      type: Date,
      default: null
    }
  },
  {
    timestamps: true,
    versionKey: false
  }
);

apiTaskSchema.index({ ownerId: 1, taskId: 1 }, { unique: true });
apiTaskSchema.index({ status: 1, updatedAt: 1 });

/* =========================================================================
   导出模型
   ========================================================================= */

export const User =
  mongoose.models.User ||
  mongoose.model("User", userSchema);

export const ApiBinding =
  mongoose.models.ApiBinding ||
  mongoose.model("ApiBinding", apiBindingSchema);

export const RedemptionCode =
  mongoose.models.RedemptionCode ||
  mongoose.model("RedemptionCode", redemptionCodeSchema);

export const RedemptionOrder =
  mongoose.models.RedemptionOrder ||
  mongoose.model("RedemptionOrder", redemptionOrderSchema);

export const CreditTransaction =
  mongoose.models.CreditTransaction ||
  mongoose.model("CreditTransaction", creditTransactionSchema);

export const Conversation =
  mongoose.models.Conversation ||
  mongoose.model("Conversation", conversationSchema);

export const GalleryItem =
  mongoose.models.GalleryItem ||
  mongoose.model("GalleryItem", galleryItemSchema);

export const Prompt =
  mongoose.models.Prompt ||
  mongoose.model("Prompt", promptSchema);

export const UserPreference =
  mongoose.models.UserPreference ||
  mongoose.model("UserPreference", preferenceSchema);

export const SystemSetting =
  mongoose.models.SystemSetting ||
  mongoose.model("SystemSetting", systemSettingSchema);

export const ApiTask =
  mongoose.models.ApiTask ||
  mongoose.model("ApiTask", apiTaskSchema);

export default {
  connectDatabase,
  User,
  ApiBinding,
  RedemptionCode,
  RedemptionOrder,
  CreditTransaction,
  Conversation,
  GalleryItem,
  Prompt,
  UserPreference,
  SystemSetting,
  ApiTask
};
const librarySnapshotSchema = new Schema(
  {
    _id: { type: String, required: true },
    revision: { type: Number, required: true },
    json: { type: String, required: true }
  },
  { timestamps: true, versionKey: false }
);

export const LibrarySnapshot =
  mongoose.models.LibrarySnapshot ||
  mongoose.model("LibrarySnapshot", librarySnapshotSchema);
