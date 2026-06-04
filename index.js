require('dotenv').config();
const express = require("express");
const app = express();
const PORT = process.env.PORT || 3000;
const swaggerUi = require('swagger-ui-express');
const swaggerJsdoc = require('swagger-jsdoc');
const swaggerOptions = {
  definition: {
    openapi: '3.0.0',
    info: {
      title: 'Hybridge Blog API',
      version: '1.0.0',
      description: 'Documentación oficial de la API de Hybridge Blog Posts con autenticación JWT.',
    },
    servers: [
      {
        url: 'https://hybridge-blog-api-v2.onrender.com',
        description: 'Servidor de Producción',
      },
      {
        url: 'http://localhost:3000',
        description: 'Servidor Local',
      }
    ],
  },
  apis: ['./index.js'], // Indicamos que las definiciones de las rutas estarán en este mismo archivo
};
const swaggerDocs = swaggerJsdoc(swaggerOptions);
app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(swaggerDocs));

// 1. IMPORTAR DEPENDENCIAS DE AUTENTICACIÓN Y SEGURIDAD
const passport = require('passport');
const LocalStrategy = require('passport-local').Strategy;
const { Strategy: JwtStrategy, ExtractJwt } = require('passport-jwt');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

// Importar los modelos de Sequelize (Base de datos)
const db = require("./models");

// Middleware para permitir que Express entienda datos en formato JSON
app.use(express.json());

// 2. INICIALIZAR PASSPORT
app.use(passport.initialize());

// ==========================================
// CONFIGURACIÓN DE ESTRATEGIAS DE PASSPORT
// ==========================================

// Estrategia Local (Login con Email y Contraseña)
passport.use('local', new LocalStrategy(
  { usernameField: 'email', passwordField: 'password', session: false },
  async (email, password, done) => {
    try {
      const UserModel = db.User || db.user || db.Users || db.users;
      
      if (!UserModel) {
        return done(new Error("El modelo de usuario no está cargado en Sequelize."), false);
      }

      const user = await UserModel.findOne({ where: { email } });
      if (!user) {
        return done(null, false, { message: 'Usuario no existe' });
      }

      const ok = await bcrypt.compare(password, user.password);
      if (!ok) {
        return done(null, false, { message: 'Contraseña incorrecta' });
      }

      return done(null, user);
    } catch (err) {
      return done(err, false);
    }
  }
));

// Estrategia JWT (Protección de Rutas)
passport.use('jwt', new JwtStrategy(
  {
    jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
    secretOrKey: process.env.JWT_SECRET,
    session: false
  },
  async (payload, done) => {
    try {
      const UserModel = db.User || db.user || db.Users || db.users;
      const user = await UserModel.findByPk(payload.id);
      if (!user) return done(null, false);
      return done(null, user);
    } catch (err) {
      return done(err, false);
    }
  }
));

// ==========================================
// RUTA BASE ORIGINAL DOCUMENTADA
// ==========================================
/**
 * @openapi
 * /:
 * get:
 * summary: Retorna el mensaje de bienvenida de la API
 * responses:
 * 200:
 * description: Respuesta exitosa
 * content:
 * application/json:
 * schema:
 * type: object
 * properties:
 * message:
 * type: string
 * example: Bienvenido a la API de Hybridge Blog Posts
 */
app.get("/", (req, res) => {
  res.json({ message: "Bienvenido a la API de Hybridge Blog Posts" });
});

// ==========================================
// 3. RUTAS DE AUTENTICACIÓN Y USUARIOS
// ==========================================

// POST - Registro de Usuarios (Signup)
app.post('/api/signup', async (req, res) => {
  try {
    const { name, email, password } = req.body;
    const hash = await bcrypt.hash(password, 10);
    
    const UserModel = db.User || db.user || db.Users || db.users;
    const user = await UserModel.create({ name, email, password: hash });
    return res.status(201).json({ id: user.id, email: user.email });
  } catch (e) {
    return res.status(400).json({ error: e.message });
  }
});

// POST - Inicio de Sesión (Login -> Genera Token)
app.post('/api/login', passport.authenticate('local', { session: false }), (req, res) => {
  const payload = { id: req.user.id };
  const token = jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: '1h' });
  return res.json({ token, token_type: 'Bearer' });
});

// GET - Ver perfil propio (Ruta Protegida)
app.get('/api/profile', passport.authenticate('jwt', { session: false }), (req, res) => {
  return res.json({ id: req.user.id, email: req.user.email, msg: 'Acceso concedido 👋' });
});

// ==========================================
// CRUD DE AUTORES (AUTHORS) - PROTEGIDO 🔒
// ==========================================

app.post('/api/authors', passport.authenticate('jwt', { session: false }), async (req, res) => {
  try {
    const { name } = req.body;
    const author = await db.Author.create({ name });
    return res.status(201).json(author);
  } catch (error) {
    console.error("Error al crear autor:", error);
    return res.status(500).json({ error: "No se pudo crear el autor" });
  }
});

app.get('/api/authors', async (req, res) => {
  try {
    const authors = await db.Author.findAll();
    return res.json(authors);
  } catch (error) {
    console.error("Error al obtener autores:", error);
    return res.status(500).json({ error: "Error en el servidor" });
  }
});

app.get('/api/authors/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const author = await db.Author.findByPk(id);
    if (!author) return res.status(404).json({ error: 'Autor no encontrado' });
    return res.json(author);
  } catch (error) {
    console.error("Error al buscar autor:", error);
    return res.status(500).json({ error: "Error en el servidor" });
  }
});

app.patch('/api/authors/:id', passport.authenticate('jwt', { session: false }), async (req, res) => {
  try {
    const { id } = req.params;
    const { name } = req.body;
    const author = await db.Author.findByPk(id);
    if (!author) return res.status(404).json({ error: 'Autor no encontrado' });

    author.name = name;
    await author.save();
    return res.json(author);
  } catch (error) {
    console.error("Error al actualizar autor:", error);
    return res.status(500).json({ error: "Error en el servidor" });
  }
});

app.delete('/api/authors/:id', passport.authenticate('jwt', { session: false }), async (req, res) => {
  try {
    const { id } = req.params;
    const author = await db.Author.findByPk(id);
    if (!author) return res.status(404).json({ error: 'Autor no encontrado' });

    await author.destroy();
    return res.json({ message: 'Autor eliminado correctamente' });
  } catch (error) {
    console.error("Error al eliminar autor:", error);
    return res.status(500).json({ error: "Error en el servidor" });
  }
});

// ==========================================
// CRUD DE PUBLICACIONES (POSTS) - PROTEGIDO 🔒
// ==========================================

app.post('/api/posts', passport.authenticate('jwt', { session: false }), async (req, res) => {
  try {
    const { title, content, authorId } = req.body;
    const newPost = await db.Post.create({ title, content, authorId: authorId || null });
    return res.status(201).json(newPost);
  } catch (error) {
    console.error("Error al crear la publicación:", error);
    return res.status(500).json({ error: "No se pudo guardar la publicación" });
  }
});

app.get('/api/posts', async (req, res) => {
  try {
    const postsFromDB = await db.Post.findAll();
    return res.json(postsFromDB);
  } catch (error) {
    console.error("Error al consultar Supabase:", error);
    return res.status(500).json({ error: "No se pudo conectar a la base de datos" });
  }
});

app.get('/api/posts/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const post = await db.Post.findByPk(id);
    if (!post) return res.status(404).json({ error: 'Publicación no encontrada' });
    return res.json(post);
  } catch (error) {
    console.error("Error al buscar la publicación:", error);
    return res.status(500).json({ error: "Error en el servidor" });
  }
});

app.patch('/api/posts/:id', passport.authenticate('jwt', { session: false }), async (req, res) => {
  try {
    const { id } = req.params;
    const { title, content } = req.body;
    const post = await db.Post.findByPk(id);
    if (!post) return res.status(404).json({ error: 'Publicación no encontrada' });

    if (title) post.title = title;
    if (content) post.content = content;
    
    await post.save();
    return res.json(post);
  } catch (error) {
    console.error("Error al actualizar la publicación:", error);
    return res.status(500).json({ error: "Error en el servidor" });
  }
});

app.delete('/api/posts/:id', passport.authenticate('jwt', { session: false }), async (req, res) => {
  try {
    const { id } = req.params;
    const post = await db.Post.findByPk(id);
    if (!post) return res.status(404).json({ error: 'Publicación no encontrada' });

    await post.destroy();
    return res.json({ message: 'Publicación eliminada correctamente' });
  } catch (error) {
    console.error("Error al eliminar la publicación:", error);
    return res.status(500).json({ error: "Error en el servidor" });
  }
});

// 4. INICIAR EL SERVIDOR (OBLIGATORIO)
app.listen(PORT, () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});