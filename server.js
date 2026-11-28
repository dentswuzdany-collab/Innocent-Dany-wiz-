
require("dotenv").config();

const express = require("express");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const multer = require("multer");
const cloudinary = require("cloudinary").v2;
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 10000;
const SITE_NAME = process.env.SITE_NAME || "Innocent | Official Website";
const SITE_URL = (process.env.SITE_URL || "http://localhost:10000").replace(/\/$/, "");

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL?.includes("localhost")
    ? false
    : { rejectUnauthorized: false },
  max: 5
});

cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET
});

app.set("trust proxy", 1);
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com", "data:"],
      imgSrc: ["'self'", "data:", "https:"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      connectSrc: ["'self'"],
      upgradeInsecureRequests: []
    }
  }
}));

app.use(express.urlencoded({ extended: false, limit: "1mb" }));
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

app.use(session({
  store: new PgSession({
    pool,
    tableName: "user_sessions",
    createTableIfMissing: true
  }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    maxAge: 8 * 60 * 60 * 1000
  }
}));

app.use((req, res, next) => {
  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString("hex");
  }

  res.locals.csrfToken = req.session.csrfToken;
  res.locals.isAdmin = !!req.session.isAdmin;
  res.locals.siteName = SITE_NAME;
  res.locals.siteUrl = SITE_URL;
  next();
});

function requireAdmin(req, res, next) {
  if (req.session.isAdmin) return next();
  res.redirect("/admin/login");
}

function checkCsrf(req, res, next) {
  const supplied = String(req.body._csrf || "");
  const expected = String(req.session.csrfToken || "");

  const a = Buffer.from(supplied);
  const b = Buffer.from(expected);

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(403).send("Invalid request. Refresh and try again.");
  }

  next();
}

function slugify(text) {
  return String(text || "")
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[^\w\s-]/g, "")
    .trim()
    .replace(/[\s_-]+/g, "-")
    .slice(0, 90) || crypto.randomUUID();
}

function meta(title, description, page = "") {
  return {
    title: title ? `${title} | ${SITE_NAME}` : SITE_NAME,
    description,
    canonical: `${SITE_URL}${page}`
  };
}

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter(req, file, cb) {
    const allowed = [
      "image/jpeg",
      "image/png",
      "image/webp",
      "image/gif"
    ];

    if (!allowed.includes(file.mimetype)) {
      return cb(new Error("Only JPG, PNG, WEBP and GIF images are allowed."));
    }

    cb(null, true);
  }
});

function uploadImage(file) {
  if (!file) return Promise.resolve(null);

  if (!process.env.CLOUDINARY_API_SECRET) {
    return Promise.reject(new Error("Cloudinary is not configured."));
  }

  return new Promise((resolve, reject) => {
    const stream = cloudinary.uploader.upload_stream({
      folder: "personal-website",
      resource_type: "image",
      transformation: [
        {
          width: 1800,
          height: 1800,
          crop: "limit",
          quality: "auto",
          fetch_format: "auto"
        }
      ]
    }, (error, result) => {
      if (error) reject(error);
      else resolve(result);
    });

    stream.end(file.buffer);
  });
}

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS posts (
      id BIGSERIAL PRIMARY KEY,
      title VARCHAR(180) NOT NULL,
      slug VARCHAR(220) UNIQUE NOT NULL,
      type VARCHAR(20) NOT NULL DEFAULT 'update',
      excerpt VARCHAR(400) DEFAULT '',
      body TEXT NOT NULL,
      image_url TEXT,
      image_public_id TEXT,
      published BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS posts_public_idx
    ON posts(published, created_at DESC);
  `);
}

app.get("/health", (req, res) => res.send("OK"));

app.get("/", async (req, res, next) => {
  try {
    const result = await pool.query(`
      SELECT * FROM posts
      WHERE published=TRUE
      ORDER BY created_at DESC
      LIMIT 6
    `);

    res.render("home", {
      posts: result.rows,
      meta: meta("", "Official personal website, biography, photographs, projects and updates.", "/")
    });
  } catch (error) {
    next(error);
  }
});

app.get("/about", (req, res) => {
  res.render("about", {
    meta: meta("About Me", "My biography, background and interests.", "/about")
  });
});

app.get("/gallery", async (req, res, next) => {
  try {
    const result = await pool.query(`
      SELECT * FROM posts
      WHERE published=TRUE AND image_url IS NOT NULL
      ORDER BY created_at DESC
    `);

    res.render("gallery", {
      photos: result.rows,
      meta: meta("Photo Gallery", "My personal photographs and memories.", "/gallery")
    });
  } catch (error) {
    next(error);
  }
});

async function showListing(req, res, next, type, heading, description, page) {
  try {
    const result = await pool.query(
      `SELECT * FROM posts
       WHERE published=TRUE AND type=$1
       ORDER BY created_at DESC`,
      [type]
    );

    res.render("listing", {
      posts: result.rows,
      heading,
      intro: description,
      meta: meta(heading, description, page)
    });
  } catch (error) {
    next(error);
  }
}

app.get("/updates", (req, res, next) =>
  showListing(req, res, next, "update", "Latest Updates",
    "Announcements, news and personal activities.", "/updates")
);

app.get("/articles", (req, res, next) =>
  showListing(req, res, next, "article", "Articles",
    "Ideas, knowledge and personal reflections.", "/articles")
);

app.get("/projects", (req, res, next) =>
  showListing(req, res, next, "project", "My Projects",
    "Innovations, projects and achievements.", "/projects")
);

app.get("/post/:slug", async (req, res, next) => {
  try {
    const result = await pool.query(
      "SELECT * FROM posts WHERE slug=$1 AND published=TRUE",
      [req.params.slug]
    );

    if (!result.rows.length) {
      return res.status(404).render("404", {
        meta: meta("Not Found", "Page not found.", req.path)
      });
    }

    const post = result.rows[0];

    res.render("post", {
      post,
      meta: meta(post.title, post.excerpt || post.body.slice(0, 250),
        `/post/${post.slug}`)
    });
  } catch (error) {
    next(error);
  }
});

app.get("/contact", (req, res) => {
  res.render("contact", {
    meta: meta("Contact", "Contact and communication information.", "/contact")
  });
});

// ADMIN LOGIN

app.get("/admin/login", (req, res) => {
  if (req.session.isAdmin) return res.redirect("/admin");
  res.render("login", { error: "" });
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 8,
  standardHeaders: "draft-7",
  legacyHeaders: false
});

app.post("/admin/login", loginLimiter, checkCsrf, async (req, res, next) => {
  try {
    const username = String(req.body.username || "");
    const password = String(req.body.password || "");
    const hash = process.env.ADMIN_PASSWORD_HASH || "";

    const valid = username === (process.env.ADMIN_USERNAME || "admin")
      && hash.startsWith("$2")
      && await bcrypt.compare(password, hash);

    if (!valid) {
      return res.status(401).render("login", {
        error: "Incorrect username or password."
      });
    }

    req.session.regenerate(error => {
      if (error) return next(error);

      req.session.isAdmin = true;
      req.session.csrfToken = crypto.randomBytes(32).toString("hex");

      res.redirect("/admin");
    });
  } catch (error) {
    next(error);
  }
});

// ADMIN DASHBOARD

app.get("/admin", requireAdmin, async (req, res, next) => {
  try {
    const result = await pool.query(
      "SELECT * FROM posts ORDER BY created_at DESC"
    );

    res.render("admin", {
      posts: result.rows,
      message: req.query.message || ""
    });
  } catch (error) {
    next(error);
  }
});

app.post("/admin/logout", requireAdmin, checkCsrf, (req, res) => {
  req.session.destroy(() => res.redirect("/"));
});

// CREATE CONTENT

app.get("/admin/new", requireAdmin, (req, res) => {
  res.render("editor", { post: null, error: "" });
});

app.post("/admin/posts", requireAdmin, checkCsrf, upload.single("image"),
  async (req, res, next) => {
    try {
      const title = String(req.body.title || "").trim().slice(0, 180);
      const body = String(req.body.body || "").trim().slice(0, 20000);
      const excerpt = String(req.body.excerpt || "").trim().slice(0, 400);
      const type = ["update", "article", "project"].includes(req.body.type)
        ? req.body.type : "update";

      if (!title || !body) {
        return res.status(400).render("editor", {
          post: req.body,
          error: "Title and content are required."
        });
      }

      const image = await uploadImage(req.file);
      let slug = slugify(title);

      const duplicate = await pool.query(
        "SELECT id FROM posts WHERE slug=$1", [slug]
      );

      if (duplicate.rowCount) slug += "-" + Date.now().toString(36);

      await pool.query(`
        INSERT INTO posts
        (title,slug,type,excerpt,body,image_url,image_public_id,published)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8)
      `, [
        title, slug, type, excerpt, body,
        image?.secure_url || null,
        image?.public_id || null,
        req.body.published === "on"
      ]);

      res.redirect("/admin?message=Content saved successfully");
    } catch (error) {
      next(error);
    }
  }
);

// EDIT CONTENT

app.get("/admin/edit/:id", requireAdmin, async (req, res, next) => {
  try {
    const result = await pool.query(
      "SELECT * FROM posts WHERE id=$1", [req.params.id]
    );

    if (!result.rows.length) return res.status(404).send("Post not found.");

    res.render("editor", { post: result.rows[0], error: "" });
  } catch (error) {
    next(error);
  }
});

app.post("/admin/edit/:id", requireAdmin, checkCsrf, upload.single("image"),
  async (req, res, next) => {
    try {
      const result = await pool.query(
        "SELECT * FROM posts WHERE id=$1", [req.params.id]
      );

      if (!result.rows.length) return res.status(404).send("Post not found.");

      const old = result.rows[0];
      const title = String(req.body.title || "").trim().slice(0, 180);
      const body = String(req.body.body || "").trim().slice(0, 20000);
      const excerpt = String(req.body.excerpt || "").trim().slice(0, 400);
      const type = ["update", "article", "project"].includes(req.body.type)
        ? req.body.type : "update";

      if (!title || !body) return res.status(400).send("Title and content required.");

      const image = await uploadImage(req.file);

      await pool.query(`
        UPDATE posts SET
          title=$1,type=$2,excerpt=$3,body=$4,
          image_url=$5,image_public_id=$6,
          published=$7,updated_at=NOW()
        WHERE id=$8
      `, [
        title, type, excerpt, body,
        image?.secure_url || old.image_url,
        image?.public_id || old.image_public_id,
        req.body.published === "on",
        req.params.id
      ]);

      res.redirect("/admin?message=Changes saved");
    } catch (error) {
      next(error);
    }
  }
);

// DELETE CONTENT

app.post("/admin/delete/:id", requireAdmin, checkCsrf, async (req, res, next) => {
  try {
    const result = await pool.query(
      "DELETE FROM posts WHERE id=$1 RETURNING image_public_id",
      [req.params.id]
    );

    if (result.rows[0]?.image_public_id) {
      cloudinary.uploader.destroy(result.rows[0].image_public_id).catch(() => {});
    }

    res.redirect("/admin?message=Content deleted");
  } catch (error) {
    next(error);
  }
});

// GOOGLE SEARCH ENGINE FILES

app.get("/robots.txt", (req, res) => {
  res.type("text/plain").send(
    `User-agent: *\nAllow: /\nDisallow: /admin\nSitemap: ${SITE_URL}/sitemap.xml\n`
  );
});

app.get("/sitemap.xml", async (req, res, next) => {
  try {
    const result = await pool.query(
      "SELECT slug,updated_at FROM posts WHERE published=TRUE"
    );

    const pages = [
      "/", "/about", "/gallery", "/updates",
      "/articles", "/projects", "/contact"
    ];

    const staticUrls = pages.map(page =>
      `<url><loc>${SITE_URL}${page}</loc></url>`
    ).join("");

    const postUrls = result.rows.map(post =>
      `<url><loc>${SITE_URL}/post/${encodeURIComponent(post.slug)}</loc><lastmod>${new Date(post.updated_at).toISOString()}</lastmod></url>`
    ).join("");

    res.type("application/xml").send(
      `<?xml version="1.0" encoding="UTF-8"?>
      <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
      ${staticUrls}${postUrls}
      </urlset>`
    );
  } catch (error) {
    next(error);
  }
});

// 404 AND ERROR HANDLING

app.use((req, res) => {
  res.status(404).render("404", {
    meta: meta("Not Found", "The requested page does not exist.", req.path)
  });
});

app.use((error, req, res, next) => {
  console.error(error);

  const message = error.message || "Unexpected server error.";

  res.status(500).send(
    `<!doctype html><html><head><title>Website error</title></head>
    <body><h1>Something went wrong</h1>
    <p>${message.replace(/[<>&"]/g, "")}</p>
    <a href="/">Return home</a></body></html>`
  );
});

initializeDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Website running on port ${PORT}`);
    });
  })
  .catch(error => {
    console.error("Database initialization failed:", error);
    process.exit(1);
  });
