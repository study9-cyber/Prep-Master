// ============================================================
// PREP MASTER - PRODUCTION BACKEND
// File: server.js
// ============================================================

require("dotenv").config();

const path = require("path");
const fs = require("fs");
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const compression = require("compression");
const mongoose = require("mongoose");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const rateLimit = require("express-rate-limit");
const Razorpay = require("razorpay");
const crypto = require("crypto");
const multer = require("multer");

const app = express();

const PORT = process.env.PORT || 10000;

const JWT_SECRET = process.env.JWT_SECRET;
const ACCESS_TOKEN_SECRET =
  process.env.ACCESS_TOKEN_SECRET || JWT_SECRET;

if (!JWT_SECRET) {
  console.error("ERROR: JWT_SECRET is missing.");
  process.exit(1);
}

// ============================================================
// DIRECTORIES
// ============================================================

const publicDir = path.join(__dirname, "public");
const uploadsDir = path.join(publicDir, "uploads");

if (!fs.existsSync(publicDir)) {
  fs.mkdirSync(publicDir, { recursive: true });
}

if (!fs.existsSync(uploadsDir)) {
  fs.mkdirSync(uploadsDir, { recursive: true });
}

// ============================================================
// APP CONFIG
// ============================================================

app.set("trust proxy", 1);

app.use(
  helmet({
    contentSecurityPolicy: false
  })
);

app.use(compression());

app.use(
  cors({
    origin: true,
    credentials: true
  })
);

app.use(
  express.json({
    limit: "2mb"
  })
);

app.use(
  express.urlencoded({
    extended: true,
    limit: "2mb"
  })
);

// ============================================================
// RATE LIMIT
// ============================================================

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 300,
  standardHeaders: true,
  legacyHeaders: false
});

app.use("/api", apiLimiter);

// ============================================================
// FILE UPLOAD
// ============================================================

const allowedImageTypes = [
  "image/jpeg",
  "image/png",
  "image/webp",
  "image/gif"
];

const storage = multer.diskStorage({
  destination: function (req, file, cb) {
    cb(null, uploadsDir);
  },

  filename: function (req, file, cb) {
    const ext = path.extname(file.originalname).toLowerCase();

    const safeName =
      path
        .basename(file.originalname, ext)
        .replace(/[^a-zA-Z0-9-_]/g, "-")
        .substring(0, 50) || "image";

    const unique =
      Date.now() +
      "-" +
      crypto.randomBytes(6).toString("hex");

    cb(null, `${safeName}-${unique}${ext}`);
  }
});

const upload = multer({
  storage,

  limits: {
    fileSize: 8 * 1024 * 1024
  },

  fileFilter: function (req, file, cb) {
    if (!allowedImageTypes.includes(file.mimetype)) {
      return cb(
        new Error(
          "Only JPG, PNG, WEBP and GIF images are allowed."
        )
      );
    }

    cb(null, true);
  }
});

// ============================================================
// BACKBLAZE B2 STORAGE
// ============================================================

let b2AuthCache = null;
let b2BucketCache = null;

function b2Configured() {
  return !!(
    process.env.B2_KEY_ID &&
    process.env.B2_APPLICATION_KEY &&
    process.env.B2_BUCKET_NAME
  );
}

async function b2Authorize(force = false) {
  if (!b2Configured()) throw new Error("Backblaze B2 is not configured.");
  if (!force && b2AuthCache && b2AuthCache.expiresAt > Date.now() + 60000) {
    return b2AuthCache;
  }

  const basic = Buffer
    .from(`${process.env.B2_KEY_ID}:${process.env.B2_APPLICATION_KEY}`)
    .toString("base64");

  const response = await fetch(
    "https://api.backblazeb2.com/b2api/v2/b2_authorize_account",
    { headers: { Authorization: `Basic ${basic}` } }
  );

  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.message || "Backblaze authorization failed.");

  b2AuthCache = {
    ...data,
    expiresAt: Date.now() + 23 * 60 * 60 * 1000
  };
  return b2AuthCache;
}

async function b2GetBucket(force = false) {
  if (b2BucketCache && !force) return b2BucketCache;

  if (process.env.B2_BUCKET_ID) {
    b2BucketCache = {
      bucketId: process.env.B2_BUCKET_ID,
      bucketName: process.env.B2_BUCKET_NAME
    };
    return b2BucketCache;
  }

  const auth = await b2Authorize(force);
  const response = await fetch(
    `${auth.apiUrl}/b2api/v2/b2_list_buckets`,
    {
      method: "POST",
      headers: {
        Authorization: auth.authorizationToken,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        accountId: auth.accountId,
        bucketName: process.env.B2_BUCKET_NAME
      })
    }
  );

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (response.status === 401) {
      b2AuthCache = null;
      return b2GetBucket(true);
    }
    throw new Error(data.message || "Could not find Backblaze bucket.");
  }

  const bucket = (data.buckets || [])[0];
  if (!bucket) throw new Error(`Backblaze bucket "${process.env.B2_BUCKET_NAME}" was not found.`);
  b2BucketCache = bucket;
  return bucket;
}

function b2SafeName(name) {
  return String(name || "file")
    .replace(/[^a-zA-Z0-9._/-]/g, "-")
    .replace(/\\+/g, "/")
    .replace(/^\/+/, "")
    .substring(0, 240);
}

async function b2UploadFile(filePath, fileName, contentType) {
  const auth = await b2Authorize();
  const bucket = await b2GetBucket();
  const stat = await fs.promises.stat(filePath);

  const sha1 = crypto.createHash("sha1");
  await new Promise((resolve, reject) => {
    const stream = fs.createReadStream(filePath);
    stream.on("data", chunk => sha1.update(chunk));
    stream.on("end", resolve);
    stream.on("error", reject);
  });

  const uploadResponse = await fetch(
    `${auth.apiUrl}/b2api/v2/b2_get_upload_url`,
    {
      method: "POST",
      headers: {
        Authorization: auth.authorizationToken,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ bucketId: bucket.bucketId })
    }
  );

  const uploadData = await uploadResponse.json().catch(() => ({}));
  if (!uploadResponse.ok) {
    if (uploadResponse.status === 401) {
      b2AuthCache = null;
      b2BucketCache = null;
      return b2UploadFile(filePath, fileName, contentType);
    }
    throw new Error(uploadData.message || "Could not get B2 upload URL.");
  }

  const putResponse = await fetch(uploadData.uploadUrl, {
    method: "POST",
    headers: {
      Authorization: uploadData.authorizationToken,
      "X-Bz-File-Name": encodeURIComponent(b2SafeName(fileName)),
      "Content-Type": contentType || "application/octet-stream",
      "Content-Length": String(stat.size),
      "X-Bz-Content-Sha1": sha1.digest("hex")
    },
    body: fs.createReadStream(filePath),
    duplex: "half"
  });

  const putData = await putResponse.json().catch(() => ({}));
  if (!putResponse.ok) {
    if (putResponse.status === 401) {
      b2AuthCache = null;
      b2BucketCache = null;
      return b2UploadFile(filePath, fileName, contentType);
    }
    throw new Error(putData.message || "Backblaze upload failed.");
  }

  return {
    fileId: putData.fileId,
    fileName: putData.fileName,
    contentType: contentType || "application/octet-stream",
    size: stat.size
  };
}

async function b2DownloadStream(fileName, res) {
  const auth = await b2Authorize();
  const encodedPath = String(fileName)
    .split("/")
    .map(part => encodeURIComponent(part))
    .join("/");

  const url =
    `${auth.downloadUrl}/file/${encodeURIComponent(process.env.B2_BUCKET_NAME)}/${encodedPath}`;

  let response = await fetch(url, {
    headers: { Authorization: auth.authorizationToken }
  });

  if (response.status === 401) {
    b2AuthCache = null;
    response = await fetch(url, {
      headers: { Authorization: (await b2Authorize(true)).authorizationToken }
    });
  }

  if (!response.ok || !response.body) {
    throw new Error("Backblaze file could not be downloaded.");
  }

  const type = response.headers.get("content-type");
  const length = response.headers.get("content-length");
  if (type) res.setHeader("Content-Type", type);
  if (length) res.setHeader("Content-Length", length);
  res.setHeader("Cache-Control", "private, no-store");

  const { Readable } = require("stream");
  Readable.fromWeb(response.body).pipe(res);
}

// ============================================================
// MONGOOSE SCHEMAS
// ============================================================

const appSchema = new mongoose.Schema(
  {
    name: {
      type: String,
      required: true,
      trim: true,
      maxlength: 150
    },

    developer: {
      type: String,
      default: "Prep Master",
      trim: true
    },

    category: {
      type: String,
      default: "Education",
      trim: true
    },

    description: {
      type: String,
      default: ""
    },

    logo: {
      type: String,
      default: ""
    },

    logoKey: { type: String, default: "" },

    screenshots: {
      type: [String],
      default: []
    },

    screenshotKeys: { type: [String], default: [] },

    banner: {
      type: String,
      default: ""
    },

    bannerKey: { type: String, default: "" },

    price: {
      type: Number,
      default: 0,
      min: 0
    },

    websiteUrl: {
      type: String,
      default: ""
    },

    downloadUrl: {
      type: String,
      default: ""
    },

    appFileKey: { type: String, default: "" },
    appFileName: { type: String, default: "" },
    appFileMime: { type: String, default: "" },
    appFileSize: { type: Number, default: 0 },

    accessType: {
      type: String,
      enum: ["free", "paid"],
      default: "free"
    },

    validity: {
      type: String,
      default: "Lifetime"
    },

    rating: {
      type: Number,
      default: 4.8,
      min: 0,
      max: 5
    },

    downloads: {
      type: Number,
      default: 0
    },

    featured: {
      type: Boolean,
      default: false
    },

    trending: {
      type: Boolean,
      default: false
    },

    published: {
      type: Boolean,
      default: true
    }
  },
  {
    timestamps: true
  }
);

const orderSchema = new mongoose.Schema(
  {
    razorpayOrderId: {
      type: String,
      unique: true,
      sparse: true
    },

    razorpayPaymentId: {
      type: String,
      default: ""
    },

    appId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "App",
      required: true
    },

    appName: {
      type: String,
      default: ""
    },

    amount: {
      type: Number,
      required: true
    },

    currency: {
      type: String,
      default: "INR"
    },

    status: {
      type: String,
      enum: ["created", "paid", "failed"],
      default: "created"
    },

    customerName: {
      type: String,
      default: ""
    },

    customerEmail: {
      type: String,
      default: ""
    },

    customerPhone: {
      type: String,
      default: ""
    }
  },
  {
    timestamps: true
  }
);

const accessSchema = new mongoose.Schema(
  {
    tokenHash: {
      type: String,
      required: true,
      unique: true
    },

    orderId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Order",
      required: true
    },

    appId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "App",
      required: true
    },

    type: {
      type: String,
      enum: ["app", "website"],
      required: true
    },

    expiresAt: {
      type: Date,
      required: true
    },

    usedAt: {
      type: Date,
      default: null
    }
  },
  {
    timestamps: true
  }
);

const adminSchema = new mongoose.Schema(
  {
    username: {
      type: String,
      unique: true,
      required: true
    },

    passwordHash: {
      type: String,
      required: true
    },

    secretHash: {
      type: String,
      required: true
    }
  },
  {
    timestamps: true
  }
);

const settingsSchema = new mongoose.Schema(
  {
    key: { type: String, unique: true, default: "main" },
    title: { type: String, default: "Prep Master" },
    tagline: { type: String, default: "LEARN • PREPARE • SUCCEED" }
  },
  { timestamps: true }
);

const AppModel = mongoose.model("App", appSchema);
const Order = mongoose.model("Order", orderSchema);
const Access = mongoose.model("Access", accessSchema);
const Admin = mongoose.model("Admin", adminSchema);
const Settings = mongoose.model("Settings", settingsSchema);

// ============================================================
// RAZORPAY
// ============================================================

let razorpay = null;

function getRazorpay() {
  if (
    !process.env.RAZORPAY_KEY_ID ||
    !process.env.RAZORPAY_KEY_SECRET
  ) {
    return null;
  }

  if (!razorpay) {
    razorpay = new Razorpay({
      key_id: process.env.RAZORPAY_KEY_ID,
      key_secret: process.env.RAZORPAY_KEY_SECRET
    });
  }

  return razorpay;
}

// ============================================================
// HELPERS
// ============================================================

function signAdmin(admin) {
  return jwt.sign(
    {
      sub: admin._id.toString(),
      username: admin.username,
      role: "admin"
    },
    JWT_SECRET,
    {
      expiresIn: "12h"
    }
  );
}

function createAccessToken() {
  return crypto.randomBytes(48).toString("hex");
}

function hashAccessToken(token) {
  return crypto
    .createHash("sha256")
    .update(token)
    .digest("hex");
}

function validHttpUrl(value) {
  if (!value) return true;

  try {
    const u = new URL(value);

    return (
      u.protocol === "http:" ||
      u.protocol === "https:"
    );
  } catch {
    return false;
  }
}

function normalizeAppBody(body) {
  const price = Number(body.price || 0);

  return {
    name: String(body.name || "").trim(),

    developer:
      String(body.developer || "Prep Master").trim(),

    category:
      String(body.category || "Education").trim(),

    description:
      String(body.description || ""),

    logo:
      String(body.logo || ""),

    logoKey:
      String(body.logoKey || ""),

    screenshots:
      Array.isArray(body.screenshots)
        ? body.screenshots.filter(Boolean)
        : [],

    screenshotKeys:
      Array.isArray(body.screenshotKeys)
        ? body.screenshotKeys.filter(Boolean)
        : [],

    banner:
      String(body.banner || ""),

    bannerKey:
      String(body.bannerKey || ""),

    price,

    websiteUrl:
      String(body.websiteUrl || "").trim(),

    downloadUrl:
      String(body.downloadUrl || "").trim(),

    appFileKey:
      String(body.appFileKey || "").trim(),

    appFileName:
      String(body.appFileName || "").trim(),

    appFileMime:
      String(body.appFileMime || "").trim(),

    appFileSize:
      Number(body.appFileSize || 0),

    accessType:
      price > 0 ? "paid" : "free",

    validity:
      String(body.validity || "Lifetime"),

    rating:
      Number(body.rating || 4.8),

    featured:
      Boolean(body.featured),

    trending:
      Boolean(body.trending),

    published:
      body.published !== false
  };
}

// ============================================================
// ADMIN AUTH
// ============================================================

function requireAdmin(req, res, next) {
  const header =
    req.headers.authorization || "";

  const token =
    header.startsWith("Bearer ")
      ? header.slice(7)
      : "";

  if (!token) {
    return res.status(401).json({
      error: "Admin authentication required"
    });
  }

  try {
    const decoded =
      jwt.verify(token, JWT_SECRET);

    if (decoded.role !== "admin") {
      throw new Error("Forbidden");
    }

    req.admin = decoded;

    next();
  } catch {
    return res.status(401).json({
      error: "Invalid or expired admin token"
    });
  }
}

// ============================================================
// ACCESS TOKEN AUTH
// ============================================================

async function requireAccess(req, res, next) {
  const token =
    req.headers["x-access-token"] ||
    req.query.token ||
    "";

  if (!token) {
    return res.status(401).json({
      error: "Access token required"
    });
  }

  try {
    const tokenHash =
      hashAccessToken(token);

    const access =
      await Access.findOne({
        tokenHash,
        expiresAt: {
          $gt: new Date()
        },
        usedAt: null
      });

    if (!access) {
      return res.status(403).json({
        error: "Access token expired or invalid"
      });
    }

    req.access = access;

    next();
  } catch {
    return res.status(403).json({
      error: "Access denied"
    });
  }
}

// ============================================================
// HEALTH
// ============================================================

app.get("/api/health", (req, res) => {
  res.json({
    ok: true,
    service: "Prep Master",
    time: new Date().toISOString()
  });
});

// ============================================================
// CONFIG
// ============================================================

app.get("/api/config", (req, res) => {
  res.json({
    razorpayKeyId:
      process.env.RAZORPAY_KEY_ID || "",

    publicUrl:
      process.env.PUBLIC_URL || ""
  });
});

// ============================================================
// PUBLIC WEBSITE SETTINGS
// ============================================================

app.get("/api/settings", async (req, res) => {
  try {
    const settings = await Settings.findOne({ key: "main" }).lean();
    res.json(settings || {
      title: "Prep Master",
      tagline: "LEARN • PREPARE • SUCCEED"
    });
  } catch {
    res.status(500).json({ error: "Unable to load website settings." });
  }
});

// ============================================================
// PUBLIC APPS
// ============================================================

app.get("/api/apps", async (req, res) => {
  try {
    const filter = {
      published: true
    };

    if (
      req.query.category &&
      req.query.category !== "All"
    ) {
      filter.category =
        req.query.category;
    }

    if (req.query.search) {
      filter.name = {
        $regex: req.query.search.trim(),
        $options: "i"
      };
    }

    const apps =
      await AppModel.find(filter)
        .sort({
          featured: -1,
          trending: -1,
          createdAt: -1
        })
        .lean();

    res.json(apps);
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: "Unable to load apps"
    });
  }
});

// ============================================================
// SINGLE APP
// ============================================================

app.get("/api/apps/:id", async (req, res) => {
  try {
    const item =
      await AppModel.findOne({
        _id: req.params.id,
        published: true
      }).lean();

    if (!item) {
      return res.status(404).json({
        error: "App not found"
      });
    }

    res.json(item);
  } catch {
    res.status(400).json({
      error: "Invalid app id"
    });
  }
});

// ============================================================
// CREATE PAYMENT ORDER
// ============================================================

app.post(
  "/api/payments/order",
  async (req, res) => {
    try {
      const {
        appId,
        customerName = "",
        customerEmail = "",
        customerPhone = ""
      } = req.body;

      if (!appId) {
        return res.status(400).json({
          error: "App ID is required"
        });
      }

      if (!customerName.trim()) {
        return res.status(400).json({
          error: "Customer name is required"
        });
      }

      if (!customerEmail.trim()) {
        return res.status(400).json({
          error: "Customer email is required"
        });
      }

      const item =
        await AppModel.findOne({
          _id: appId,
          published: true
        });

      if (!item) {
        return res.status(404).json({
          error: "App not found"
        });
      }

      if (
        item.accessType !== "paid" ||
        item.price <= 0
      ) {
        return res.status(400).json({
          error: "This item is free"
        });
      }

      const rp = getRazorpay();

      if (!rp) {
        return res.status(503).json({
          error:
            "Razorpay is not configured on the server."
        });
      }

      const amount =
        Math.round(item.price * 100);

      const razorpayOrder =
        await rp.orders.create({
          amount,
          currency: "INR",
          receipt:
            `pm_${Date.now()}`
        });

      await Order.create({
        razorpayOrderId:
          razorpayOrder.id,

        appId: item._id,

        appName: item.name,

        amount: item.price,

        currency: "INR",

        status: "created",

        customerName:
          customerName.trim(),

        customerEmail:
          customerEmail.trim(),

        customerPhone:
          customerPhone.trim()
      });

      res.json({
        success: true,

        orderId:
          razorpayOrder.id,

        amount,

        currency: "INR",

        keyId:
          process.env.RAZORPAY_KEY_ID,

        app: {
          id: item._id,
          name: item.name,
          validity: item.validity
        }
      });
    } catch (error) {
      console.error(
        "CREATE ORDER ERROR:",
        error
      );

      res.status(500).json({
        error:
          "Could not create payment order"
      });
    }
  }
);

// ============================================================
// PAYMENT VERIFY
// ============================================================

app.post(
  "/api/payments/verify",
  async (req, res) => {
    try {
      const {
        razorpay_order_id,
        razorpay_payment_id,
        razorpay_signature
      } = req.body;

      if (
        !razorpay_order_id ||
        !razorpay_payment_id ||
        !razorpay_signature
      ) {
        return res.status(400).json({
          error:
            "Incomplete payment verification data"
        });
      }

      if (
        !process.env.RAZORPAY_KEY_SECRET
      ) {
        return res.status(503).json({
          error:
            "Payment verification is not configured."
        });
      }

      const expected =
        crypto
          .createHmac(
            "sha256",
            process.env.RAZORPAY_KEY_SECRET
          )
          .update(
            `${razorpay_order_id}|${razorpay_payment_id}`
          )
          .digest("hex");

      const expectedBuffer =
        Buffer.from(expected);

      const receivedBuffer =
        Buffer.from(
          razorpay_signature
        );

      if (
        expectedBuffer.length !==
        receivedBuffer.length
      ) {
        return res.status(400).json({
          error:
            "Payment signature verification failed"
        });
      }

      if (
        !crypto.timingSafeEqual(
          expectedBuffer,
          receivedBuffer
        )
      ) {
        return res.status(400).json({
          error:
            "Payment signature verification failed"
        });
      }

      const order =
        await Order.findOne({
          razorpayOrderId:
            razorpay_order_id
        });

      if (!order) {
        return res.status(404).json({
          error: "Order not found"
        });
      }

      if (order.status === "paid") {
        return res.status(400).json({
          error:
            "This payment has already been processed"
        });
      }

      order.razorpayPaymentId =
        razorpay_payment_id;

      order.status = "paid";

      await order.save();

      const item =
        await AppModel.findById(
          order.appId
        ).lean();

      if (!item) {
        return res.status(404).json({
          error:
            "Purchased item no longer exists"
        });
      }

      res.json({
        success: true,

        orderId: order._id,

        app: {
          id: item._id,
          name: item.name,
          websiteUrl:
            item.websiteUrl,
          downloadUrl:
            item.downloadUrl,
          appFileKey:
            item.appFileKey || "",
          validity:
            item.validity
        }
      });
    } catch (error) {
      console.error(
        "VERIFY PAYMENT ERROR:",
        error
      );

      res.status(500).json({
        error:
          "Payment verification failed"
      });
    }
  }
);

// ============================================================
// GENERATE ACCESS TOKEN
// ============================================================

app.post(
  "/api/access/create",
  async (req, res) => {
    try {
      const {
        orderId,
        type
      } = req.body;

      if (
        !orderId ||
        !["app", "website"].includes(type)
      ) {
        return res.status(400).json({
          error:
            "Invalid access request"
        });
      }

      const order =
        await Order.findOne({
          _id: orderId,
          status: "paid"
        });

      if (!order) {
        return res.status(403).json({
          error:
            "Paid order required"
        });
      }

      const token =
        createAccessToken();

      const tokenHash =
        hashAccessToken(token);

      const app =
        await AppModel.findById(
          order.appId
        ).lean();

      if (!app) {
        return res.status(404).json({
          error: "App not found"
        });
      }

      // Default lifetime access.
      // If you later want 30/90/365 days,
      // this can be controlled from admin.
      const expiresAt =
        new Date(
          Date.now() +
          3650 *
          24 *
          60 *
          60 *
          1000
        );

      await Access.create({
        tokenHash,
        orderId: order._id,
        appId: app._id,
        type,
        expiresAt
      });

      const destination =
        type === "website"
          ? app.websiteUrl
          : (app.appFileKey
              ? `/api/access/download?token=${encodeURIComponent(token)}`
              : app.downloadUrl);

      if (!destination) {
        return res.status(400).json({
          error:
            "Destination URL or uploaded app file is not configured by admin"
        });
      }

      const url =
        type === "website"
          ? `/api/access/website?token=${encodeURIComponent(token)}`
          : `/api/access/download?token=${encodeURIComponent(token)}`;

      res.json({
        success: true,
        token,
        expiresAt,
        type,
        destination,
        url
      });
    } catch (error) {
      console.error(
        "ACCESS TOKEN ERROR:",
        error
      );

      res.status(500).json({
        error:
          "Could not create access token"
      });
    }
  }
);

// ============================================================
// PRIVATE B2 MEDIA
// ============================================================

app.get("/api/media", async (req, res) => {
  try {
    const key = String(req.query.key || "");
    if (!key || key.includes("..") || key.startsWith("/")) {
      return res.status(400).json({ error: "Invalid media key" });
    }
    await b2DownloadStream(key, res);
  } catch (error) {
    console.error("MEDIA ERROR:", error.message);
    if (!res.headersSent) res.status(404).json({ error: "Media not found" });
  }
});

// ============================================================
// FREE APP DOWNLOAD
// ============================================================

app.get("/api/free-download/:id", async (req, res) => {
  try {
    const item = await AppModel.findOne({
      _id: req.params.id,
      published: true
    }).lean();

    if (!item) return res.status(404).json({ error: "App not found." });
    if (item.accessType === "paid" && Number(item.price) > 0) {
      return res.status(402).json({ error: "Payment required." });
    }

    if (item.appFileKey) {
      await AppModel.updateOne(
        { _id: item._id },
        { $inc: { downloads: 1 } }
      );
      const filename = String(item.appFileName || "app.apk")
        .replace(/[^a-zA-Z0-9._-]/g, "_");
      res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
      return await b2DownloadStream(item.appFileKey, res);
    }

    if (item.downloadUrl) return res.redirect(item.downloadUrl);

    return res.status(404).json({ error: "App file has not been uploaded." });
  } catch (error) {
    console.error("FREE DOWNLOAD ERROR:", error);
    if (!res.headersSent) res.status(500).json({ error: "Could not download app." });
  }
});

// ============================================================
// ONE-TIME APP DOWNLOAD
// ============================================================

app.get("/api/access/download", async (req, res) => {
  try {
    const token = String(req.query.token || "");
    if (!token) return res.status(401).json({ error: "Access token required" });

    const access = await Access.findOneAndUpdate(
      {
        tokenHash: hashAccessToken(token),
        type: "app",
        expiresAt: { $gt: new Date() },
        usedAt: null
      },
      { $set: { usedAt: new Date() } },
      { new: true }
    );

    if (!access) return res.status(403).json({ error: "Download token expired, invalid or already used." });

    const item = await AppModel.findById(access.appId).lean();
    if (!item) return res.status(404).json({ error: "App not found" });

    if (item.appFileKey || item.downloadUrl) {
      await AppModel.updateOne(
        { _id: item._id },
        { $inc: { downloads: 1 } }
      );
    }

    if (item.appFileKey) {
      const filename = String(item.appFileName || "app.apk")
        .replace(/[^a-zA-Z0-9._-]/g, "_");
      res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
      return await b2DownloadStream(item.appFileKey, res);
    }

    if (item.downloadUrl) return res.redirect(item.downloadUrl);

    return res.status(404).json({ error: "App file has not been uploaded by admin." });
  } catch (error) {
    console.error("DOWNLOAD ERROR:", error);
    if (!res.headersSent) res.status(500).json({ error: "Could not download app." });
  }
});

// ============================================================
// ONE-TIME WEBSITE ACCESS
// ============================================================

app.get("/api/access/website", async (req, res) => {
  try {
    const token = String(req.query.token || "");
    if (!token) return res.status(401).send("Access token required.");

    const access = await Access.findOneAndUpdate(
      {
        tokenHash: hashAccessToken(token),
        type: "website",
        expiresAt: { $gt: new Date() },
        usedAt: null
      },
      { $set: { usedAt: new Date() } },
      { new: true }
    );

    if (!access) return res.status(403).send("Access token expired, invalid or already used.");

    const item = await AppModel.findById(access.appId).lean();
    if (!item || !item.websiteUrl) return res.status(404).send("Website link is not configured.");
    if (!validHttpUrl(item.websiteUrl)) return res.status(400).send("Invalid website URL.");
    return res.redirect(item.websiteUrl);
  } catch (error) {
    console.error("WEBSITE ACCESS ERROR:", error);
    return res.status(500).send("Could not open website.");
  }
});

// ============================================================
// PROTECTED ACCESS CHECK
// ============================================================

app.get(
  "/api/access/check",
  requireAccess,
  async (req, res) => {
    try {
      const app =
        await AppModel.findById(
          req.access.appId
        ).lean();

      if (!app) {
        return res.status(404).json({
          error: "App not found"
        });
      }

      const destination =
        req.access.type === "website"
          ? app.websiteUrl
          : app.downloadUrl;

      if (!destination) {
        return res.status(404).json({
          error:
            "Destination URL not configured"
        });
      }

      res.json({
        success: true,
        type: req.access.type,
        destination,
        expiresAt:
          req.access.expiresAt
      });
    } catch {
      res.status(500).json({
        error:
          "Could not verify access"
      });
    }
  }
);

// ============================================================
// ADMIN LOGIN
// ============================================================

app.post(
  "/api/admin/login",
  async (req, res) => {
    try {
      const {
        username,
        password,
        secretKey
      } = req.body;

      const admin =
        await Admin.findOne({
          username
        });

      if (!admin) {
        return res.status(401).json({
          error:
            "Invalid admin credentials"
        });
      }

      const passOk =
        await bcrypt.compare(
          password || "",
          admin.passwordHash
        );

      const secretOk =
        await bcrypt.compare(
          secretKey || "",
          admin.secretHash
        );

      if (!passOk || !secretOk) {
        return res.status(401).json({
          error:
            "Invalid admin credentials"
        });
      }

      res.json({
        token:
          signAdmin(admin),

        username:
          admin.username
      });
    } catch (error) {
      console.error(error);

      res.status(500).json({
        error: "Login failed"
      });
    }
  }
);

// ============================================================
// ADMIN - ALL APPS
// ============================================================

app.get(
  "/api/admin/apps",
  requireAdmin,
  async (req, res) => {
    try {
      const apps =
        await AppModel.find()
          .sort({
            createdAt: -1
          })
          .lean();

      res.json(apps);
    } catch {
      res.status(500).json({
        error:
          "Unable to load admin apps"
      });
    }
  }
);

// ============================================================
// ADMIN - CREATE APP
// ============================================================

app.post(
  "/api/admin/apps",
  requireAdmin,
  async (req, res) => {
    try {
      const body =
        normalizeAppBody(req.body);

      if (!body.name) {
        return res.status(400).json({
          error: "App name is required"
        });
      }

      if (
        !validHttpUrl(
          body.websiteUrl
        ) ||
        !validHttpUrl(
          body.downloadUrl
        )
      ) {
        return res.status(400).json({
          error:
            "Website/download URL must be http(s)"
        });
      }

      const item =
        await AppModel.create(body);

      res.status(201).json(item);
    } catch (error) {
      console.error(error);

      res.status(400).json({
        error:
          error.message ||
          "Could not create app"
      });
    }
  }
);

// ============================================================
// ADMIN - UPDATE APP
// ============================================================

app.put(
  "/api/admin/apps/:id",
  requireAdmin,
  async (req, res) => {
    try {
      const body =
        normalizeAppBody(req.body);

      if (
        !validHttpUrl(
          body.websiteUrl
        ) ||
        !validHttpUrl(
          body.downloadUrl
        )
      ) {
        return res.status(400).json({
          error:
            "Website/download URL must be http(s)"
        });
      }

      const item =
        await AppModel.findByIdAndUpdate(
          req.params.id,
          body,
          {
            new: true,
            runValidators: true
          }
        );

      if (!item) {
        return res.status(404).json({
          error: "App not found"
        });
      }

      res.json(item);
    } catch (error) {
      res.status(400).json({
        error:
          error.message ||
          "Could not update app"
      });
    }
  }
);

// ============================================================
// ADMIN - DELETE APP
// ============================================================

app.delete(
  "/api/admin/apps/:id",
  requireAdmin,
  async (req, res) => {
    try {
      await AppModel.findByIdAndDelete(
        req.params.id
      );

      await Access.deleteMany({
        appId: req.params.id
      });

      res.json({
        success: true
      });
    } catch {
      res.status(400).json({
        error:
          "Could not delete app"
      });
    }
  }
);

// ============================================================
// ADMIN - BACKBLAZE B2 UPLOAD
// ============================================================

const uploadAll = multer({
  storage,
  limits: { fileSize: 300 * 1024 * 1024 },
  fileFilter: function (req, file, cb) {
    const kind = String(req.body.kind || "");
    const imageOk = allowedImageTypes.includes(file.mimetype);
    const apkOk =
      file.mimetype === "application/vnd.android.package-archive" ||
      /\\.apk$/i.test(file.originalname);

    if (["logo", "banner", "screenshot"].includes(kind) && !imageOk) {
      return cb(new Error("Only JPG, PNG, WEBP and GIF images are allowed."));
    }
    if (kind === "apk" && !apkOk) {
      return cb(new Error("Only APK files are allowed."));
    }
    if (!["logo", "banner", "screenshot", "apk"].includes(kind)) {
      return cb(new Error("Invalid upload type."));
    }
    cb(null, true);
  }
});

app.post("/api/admin/upload", requireAdmin, uploadAll.single("file"), async (req, res) => {
  let tempPath = "";
  try {
    if (!b2Configured()) {
      return res.status(503).json({ error: "Backblaze B2 is not configured on the server." });
    }
    if (!req.file) return res.status(400).json({ error: "File is required." });

    tempPath = req.file.path;
    const kind = String(req.body.kind || "file");
    const folder = kind === "apk" ? "apps" : `images/${kind}`;
    const fileName =
      `${folder}/${Date.now()}-${crypto.randomBytes(6).toString("hex")}-${b2SafeName(req.file.originalname)}`;

    const uploaded = await b2UploadFile(tempPath, fileName, req.file.mimetype);

    res.json({
      success: true,
      kind,
      key: uploaded.fileName,
      url: `/api/media?key=${encodeURIComponent(uploaded.fileName)}`,
      fileName: req.file.originalname,
      mime: uploaded.contentType,
      size: uploaded.size
    });
  } catch (error) {
    console.error("B2 UPLOAD ERROR:", error);
    res.status(400).json({ error: error.message || "Backblaze upload failed." });
  } finally {
    if (tempPath) fs.promises.unlink(tempPath).catch(() => {});
  }
});

// ============================================================
// ADMIN - ORDERS
// ============================================================

app.get(
  "/api/admin/orders",
  requireAdmin,
  async (req, res) => {
    try {
      const orders =
        await Order.find()
          .sort({
            createdAt: -1
          })
          .limit(500)
          .lean();

      res.json(orders);
    } catch {
      res.status(500).json({
        error:
          "Unable to load orders"
      });
    }
  }
);

// ============================================================
// ADMIN - STATS
// ============================================================

app.get(
  "/api/admin/stats",
  requireAdmin,
  async (req, res) => {
    try {
      const [
        apps,
        orders,
        paid
      ] =
        await Promise.all([
          AppModel.countDocuments(),

          Order.countDocuments(),

          Order.find({
            status: "paid"
          }).lean()
        ]);

      const revenue =
        paid.reduce(
          (sum, order) =>
            sum +
            Number(
              order.amount || 0
            ),
          0
        );

      const downloads =
        await AppModel.aggregate([
          {
            $group: {
              _id: null,
              total: {
                $sum: "$downloads"
              }
            }
          }
        ]);

      res.json({
        apps,

        orders,

        paidOrders:
          paid.length,

        revenue,

        downloads:
          downloads[0]?.total || 0
      });
    } catch {
      res.status(500).json({
        error:
          "Unable to load statistics"
      });
    }
  }
);

// ============================================================
// ADMIN - CUSTOMERS / BUYERS
// ============================================================

app.get(
  "/api/admin/customers",
  requireAdmin,
  async (req, res) => {
    try {
      const customers =
        await Order.find()
          .select(
            "appName amount status customerName customerEmail customerPhone razorpayPaymentId createdAt"
          )
          .sort({
            createdAt: -1
          })
          .limit(500)
          .lean();

      res.json(customers);
    } catch {
      res.status(500).json({
        error:
          "Unable to load customers"
      });
    }
  }
);

// ============================================================
// ADMIN - WEBSITE SETTINGS
// ============================================================

app.get("/api/admin/settings", requireAdmin, async (req, res) => {
  const settings = await Settings.findOne({ key: "main" }).lean();
  res.json(settings || {
    key: "main",
    title: "Prep Master",
    tagline: "LEARN • PREPARE • SUCCEED"
  });
});

app.put("/api/admin/settings", requireAdmin, async (req, res) => {
  try {
    const title = String(req.body.title || "Prep Master").trim().slice(0, 100);
    const tagline = String(req.body.tagline || "LEARN • PREPARE • SUCCEED").trim().slice(0, 180);

    const settings = await Settings.findOneAndUpdate(
      { key: "main" },
      { key: "main", title, tagline },
      { upsert: true, new: true, runValidators: true }
    ).lean();

    res.json(settings);
  } catch (error) {
    res.status(400).json({ error: error.message || "Could not save website settings." });
  }
});

// ============================================================
// UPLOAD ERROR HANDLER
// ============================================================

app.use(
  (err, req, res, next) => {
    if (
      err instanceof multer.MulterError
    ) {
      return res.status(400).json({
        error:
          `Upload error: ${err.message}`
      });
    }

    if (err) {
      console.error(err);

      return res.status(400).json({
        error:
          err.message ||
          "Request failed"
      });
    }

    next();
  }
);

// ============================================================
// STATIC FILES
// ============================================================

app.use(
  "/uploads",
  express.static(uploadsDir, {
    maxAge: "1d"
  })
);

app.use(
  express.static(publicDir, {
    extensions: ["html"]
  })
);

// ============================================================
// SPA / HTML FALLBACK
// ============================================================

app.get(
  "*splat",
  (req, res) => {
    res.sendFile(
      path.join(
        publicDir,
        "index.html"
      )
    );
  }
);

// ============================================================
// ADMIN INITIALIZATION
// ============================================================

async function ensureSettings() {
  await Settings.findOneAndUpdate(
    { key: "main" },
    {
      $setOnInsert: {
        key: "main",
        title: "Prep Master",
        tagline: "LEARN • PREPARE • SUCCEED"
      }
    },
    { upsert: true }
  );
}

async function ensureAdmin() {
  const username =
    process.env.ADMIN_USERNAME;

  const password =
    process.env.ADMIN_PASSWORD;

  const secretKey =
    process.env.ADMIN_SECRET_KEY;

  if (
    !username ||
    !password ||
    !secretKey
  ) {
    console.warn(
      "WARNING: Admin environment variables are missing."
    );

    return;
  }

  const passwordHash =
    await bcrypt.hash(
      password,
      12
    );

  const secretHash =
    await bcrypt.hash(
      secretKey,
      12
    );

  await Admin.findOneAndUpdate(
    {
      username
    },
    {
      username,
      passwordHash,
      secretHash
    },
    {
      upsert: true,
      new: true
    }
  );

  console.log(
    `Admin account ready: ${username}`
  );
}

// ============================================================
// DEMO DATA
// ============================================================

async function ensureDemoApps() {
  if (
    await AppModel.countDocuments() > 0
  ) {
    return;
  }

  await AppModel.insertMany([
    {
      name: "Study IQ",

      developer: "LALIT",

      category: "Education",

      description:
        "Competitive exam preparation, classes and study material.",

      logo:
        "https://placehold.co/256x256/111827/facc15?text=STUDY+IQ",

      screenshots: [
        "https://placehold.co/600x1000/0b0b0d/facc15?text=Course+Screen",

        "https://placehold.co/600x1000/0b0b0d/facc15?text=Course+Details",

        "https://placehold.co/600x1000/0b0b0d/facc15?text=Video+Player"
      ],

      banner:
        "https://placehold.co/1400x500/07111a/facc15?text=STUDY+IQ",

      price: 0,

      websiteUrl:
        "https://example.com",

      downloadUrl:
        "https://example.com",

      accessType: "free",

      validity: "Lifetime",

      rating: 4.8,

      downloads: 23000,

      featured: true,

      trending: true,

      published: true
    },

    {
      name:
        "UP PCS Prelims 2026 - Pratigya Crash Course",

      developer:
        "Rojgar With Ankit",

      category:
        "UPSC/UPPCS",

      description:
        "Demo paid course listing for Prep Master.",

      logo:
        "https://placehold.co/256x256/111827/facc15?text=UPPCS",

      screenshots: [
        "https://placehold.co/600x1000/0b0b0d/facc15?text=Batch+Screen"
      ],

      banner:
        "https://placehold.co/1400x700/08121d/facc15?text=UPPCS+2026",

      price: 799,

      websiteUrl:
        "https://example.com",

      downloadUrl:
        "https://example.com",

      accessType: "paid",

      validity: "Lifetime",

      rating: 4.9,

      downloads: 0,

      featured: true,

      trending: true,

      published: true
    }
  ]);

  console.log(
    "Demo apps created."
  );
}

// ============================================================
// DATABASE + SERVER
// ============================================================

async function startServer() {
  try {
    if (!process.env.MONGODB_URI) {
      throw new Error(
        "MONGODB_URI is missing"
      );
    }

    await mongoose.connect(
      process.env.MONGODB_URI
    );

    console.log(
      "MongoDB connected"
    );

    await ensureAdmin();

    await ensureSettings();

    await ensureDemoApps();

    app.listen(
      PORT,
      () => {
        console.log(
          `Prep Master running on port ${PORT}`
        );
      }
    );
  } catch (error) {
    console.error(
      "Server startup failed:",
      error.message
    );

    process.exit(1);
  }
}

startServer();