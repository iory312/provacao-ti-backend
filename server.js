// ============================================================
// Aprovação TI — Mission Control: Backend API
// Node.js + Express + PostgreSQL + JWT + bcrypt
// ============================================================
require('dotenv').config();

const express    = require('express');
const cors       = require('cors');
const bcrypt     = require('bcrypt');
const jwt        = require('jsonwebtoken');
const { Pool }   = require('pg');
const rateLimit  = require('express-rate-limit');

// ── Config ────────────────────────────────────────────────────
const PORT         = process.env.PORT || 3000;
const JWT_SECRET   = process.env.JWT_SECRET;
const JWT_EXPIRES  = process.env.JWT_EXPIRES_IN || '7d';
const FRONTEND_URL = process.env.FRONTEND_URL || '*';

if (!JWT_SECRET) {
  console.error('ERRO: variável JWT_SECRET não definida no .env');
  process.exit(1);
}
if (!process.env.DATABASE_URL) {
  console.error('ERRO: variável DATABASE_URL não definida no .env');
  process.exit(1);
}

// ── Banco de dados ────────────────────────────────────────────
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL.includes('localhost') ? false : { rejectUnauthorized: false }
});

// Testa a conexão ao iniciar
pool.query('SELECT 1').then(() => {
  console.log('✅ Banco de dados conectado');
}).catch(err => {
  console.error('❌ Falha ao conectar ao banco:', err.message);
  process.exit(1);
});

// ── Express ───────────────────────────────────────────────────
const app = express();

app.use(cors({
  origin: FRONTEND_URL === '*' ? true : FRONTEND_URL,
  credentials: true
}));

app.use(express.json({ limit: '10mb' })); // dados de estudo podem ser grandes

// Rate limiting para rotas de auth (evita força bruta)
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutos
  max: 20,                   // máx 20 tentativas por IP
  message: { error: 'Muitas tentativas. Aguarde 15 minutos.' },
  standardHeaders: true,
  legacyHeaders: false
});

// Rate limiting geral
const generalLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minuto
  max: 120,
  standardHeaders: true,
  legacyHeaders: false
});
app.use('/api', generalLimiter);

// ── Middleware de autenticação ────────────────────────────────
function autenticar(req, res, next) {
  const header = req.headers['authorization'];
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Token não fornecido' });
  }
  const token = header.slice(7);
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.userId  = payload.sub;
    req.userEmail = payload.email;
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Token inválido ou expirado' });
  }
}

// ── Helpers ───────────────────────────────────────────────────
function validarEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

// ── ROTAS ─────────────────────────────────────────────────────

// Health check
app.get('/api/health', (req, res) => {
  res.json({ ok: true, ts: new Date().toISOString() });
});

// ── POST /api/register ─────────────────────────────────────────
// Cria uma conta nova.
// Body: { email, senha, nome }
app.post('/api/register', authLimiter, async (req, res) => {
  try {
    const { email, senha, nome = '' } = req.body;

    // Validações
    if (!email || !senha) {
      return res.status(400).json({ error: 'E-mail e senha são obrigatórios' });
    }
    if (!validarEmail(email)) {
      return res.status(400).json({ error: 'E-mail inválido' });
    }
    if (senha.length < 8) {
      return res.status(400).json({ error: 'Senha deve ter ao menos 8 caracteres' });
    }

    const emailNorm = email.toLowerCase().trim();

    // Verifica se já existe
    const { rows } = await pool.query('SELECT id FROM users WHERE email = $1', [emailNorm]);
    if (rows.length > 0) {
      return res.status(409).json({ error: 'E-mail já cadastrado' });
    }

    // Hash da senha
    const senha_hash = await bcrypt.hash(senha, 12);

    // Cria usuário
    const { rows: newUser } = await pool.query(
      'INSERT INTO users (email, senha_hash, nome) VALUES ($1, $2, $3) RETURNING id, email, nome',
      [emailNorm, senha_hash, nome.trim()]
    );
    const user = newUser[0];

    // Cria linha de dados vazia para o usuário
    await pool.query(
      'INSERT INTO dados_usuario (user_id) VALUES ($1) ON CONFLICT DO NOTHING',
      [user.id]
    );

    // Gera JWT
    const token = jwt.sign(
      { sub: user.id, email: user.email },
      JWT_SECRET,
      { expiresIn: JWT_EXPIRES }
    );

    res.status(201).json({
      token,
      user: { id: user.id, email: user.email, nome: user.nome }
    });
  } catch (err) {
    console.error('Erro no register:', err);
    res.status(500).json({ error: 'Erro interno do servidor' });
  }
});

// ── POST /api/login ────────────────────────────────────────────
// Autentica e retorna JWT.
// Body: { email, senha }
app.post('/api/login', authLimiter, async (req, res) => {
  try {
    const { email, senha } = req.body;

    if (!email || !senha) {
      return res.status(400).json({ error: 'E-mail e senha são obrigatórios' });
    }

    const emailNorm = email.toLowerCase().trim();
    const { rows } = await pool.query(
      'SELECT id, email, nome, senha_hash FROM users WHERE email = $1',
      [emailNorm]
    );

    if (rows.length === 0) {
      // Mensagem genérica para não revelar se o e-mail existe
      return res.status(401).json({ error: 'E-mail ou senha incorretos' });
    }

    const user = rows[0];
    const senhaOk = await bcrypt.compare(senha, user.senha_hash);
    if (!senhaOk) {
      return res.status(401).json({ error: 'E-mail ou senha incorretos' });
    }

    // Garante que a linha de dados existe
    await pool.query(
      'INSERT INTO dados_usuario (user_id) VALUES ($1) ON CONFLICT DO NOTHING',
      [user.id]
    );

    const token = jwt.sign(
      { sub: user.id, email: user.email },
      JWT_SECRET,
      { expiresIn: JWT_EXPIRES }
    );

    res.json({
      token,
      user: { id: user.id, email: user.email, nome: user.nome }
    });
  } catch (err) {
    console.error('Erro no login:', err);
    res.status(500).json({ error: 'Erro interno do servidor' });
  }
});

// ── GET /api/me ────────────────────────────────────────────────
// Retorna dados do usuário logado.
app.get('/api/me', autenticar, async (req, res) => {
  try {
    const { rows } = await pool.query(
      'SELECT id, email, nome, concurso_ativo, preferencias, criado_em FROM users WHERE id = $1',
      [req.userId]
    );
    if (rows.length === 0) return res.status(404).json({ error: 'Usuário não encontrado' });
    res.json({ user: rows[0] });
  } catch (err) {
    console.error('Erro no /me:', err);
    res.status(500).json({ error: 'Erro interno do servidor' });
  }
});

// ── GET /api/dados ─────────────────────────────────────────────
// Retorna todos os dados do usuário no formato idêntico ao backup.
// { dados: { cam_sessoes: "...", cam_flash: "...", ... }, concurso_ativo, preferencias }
app.get('/api/dados', autenticar, async (req, res) => {
  try {
    const { rows } = await pool.query(
      `SELECT d.*, u.concurso_ativo, u.preferencias, u.nome
       FROM dados_usuario d
       JOIN users u ON u.id = d.user_id
       WHERE d.user_id = $1`,
      [req.userId]
    );

    if (rows.length === 0) {
      // Sem dados ainda — retorna defaults
      return res.json({
        dados: {},
        concurso_ativo: 'iss',
        preferencias: {},
        nome: ''
      });
    }

    const row = rows[0];
    const dados = {
      cam_sessoes:  row.cam_sessoes,
      cam_sims:     row.cam_sims,
      cam_cron2:    row.cam_cron2,
      cam_dias:     row.cam_dias,
      cam_edital:   row.cam_edital,
      cam_flash:    row.cam_flash,
      cam_erros:    row.cam_erros,
      cam_pom:      row.cam_pom,
      cam_metas:    row.cam_metas,
      cam_revisoes: row.cam_revisoes,
      cam_ciclo:    row.cam_ciclo
    };

    res.json({
      dados,
      concurso_ativo: row.concurso_ativo,
      preferencias: row.preferencias || {},
      nome: row.nome || ''
    });
  } catch (err) {
    console.error('Erro no GET /dados:', err);
    res.status(500).json({ error: 'Erro interno do servidor' });
  }
});

// ── PUT /api/dados ─────────────────────────────────────────────
// Salva todos os dados do usuário.
// Body: { dados: { cam_sessoes: "...", ... }, concurso_ativo, preferencias }
app.put('/api/dados', autenticar, async (req, res) => {
  try {
    const { dados = {}, concurso_ativo, preferencias } = req.body;

    // Valida concurso_ativo
    const concursosValidos = ['iss', 'tjam', 'abin'];
    const concurso = concursosValidos.includes(concurso_ativo) ? concurso_ativo : null;

    // Atualiza dados de estudo
    await pool.query(
      `INSERT INTO dados_usuario
         (user_id, cam_sessoes, cam_sims, cam_cron2, cam_dias, cam_edital,
          cam_flash, cam_erros, cam_pom, cam_metas, cam_revisoes, cam_ciclo)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
       ON CONFLICT (user_id) DO UPDATE SET
         cam_sessoes  = EXCLUDED.cam_sessoes,
         cam_sims     = EXCLUDED.cam_sims,
         cam_cron2    = EXCLUDED.cam_cron2,
         cam_dias     = EXCLUDED.cam_dias,
         cam_edital   = EXCLUDED.cam_edital,
         cam_flash    = EXCLUDED.cam_flash,
         cam_erros    = EXCLUDED.cam_erros,
         cam_pom      = EXCLUDED.cam_pom,
         cam_metas    = EXCLUDED.cam_metas,
         cam_revisoes = EXCLUDED.cam_revisoes,
         cam_ciclo    = EXCLUDED.cam_ciclo`,
      [
        req.userId,
        dados.cam_sessoes  ?? '[]',
        dados.cam_sims     ?? '[{"nota":"","data":"","banca":""},{"nota":"","data":"","banca":""},{"nota":"","data":"","banca":""},{"nota":"","data":"","banca":""},{"nota":"","data":"","banca":""},{"nota":"","data":"","banca":""}]',
        dados.cam_cron2    ?? '{}',
        dados.cam_dias     ?? '[true,true,true,true,true,true,false]',
        dados.cam_edital   ?? '{}',
        dados.cam_flash    ?? '[]',
        dados.cam_erros    ?? '[]',
        dados.cam_pom      ?? '[]',
        dados.cam_metas    ?? '{}',
        dados.cam_revisoes ?? '[]',
        dados.cam_ciclo    ?? 'null'
      ]
    );

    // Atualiza concurso e preferências no perfil
    if (concurso || preferencias !== undefined) {
      const updates = [];
      const params  = [req.userId];
      if (concurso) {
        updates.push(`concurso_ativo = $${params.length + 1}`);
        params.push(concurso);
      }
      if (preferencias !== undefined) {
        updates.push(`preferencias = $${params.length + 1}`);
        params.push(JSON.stringify(preferencias));
      }
      if (updates.length > 0) {
        await pool.query(
          `UPDATE users SET ${updates.join(', ')} WHERE id = $1`,
          params
        );
      }
    }

    res.json({ ok: true });
  } catch (err) {
    console.error('Erro no PUT /dados:', err);
    res.status(500).json({ error: 'Erro interno do servidor' });
  }
});

// ── PUT /api/me ────────────────────────────────────────────────
// Atualiza nome / concurso_ativo do perfil.
app.put('/api/me', autenticar, async (req, res) => {
  try {
    const { nome, concurso_ativo } = req.body;
    const concursosValidos = ['iss', 'tjam', 'abin'];
    const updates = [];
    const params  = [req.userId];

    if (nome !== undefined) {
      updates.push(`nome = $${params.length + 1}`);
      params.push(String(nome).trim().slice(0, 100));
    }
    if (concurso_ativo && concursosValidos.includes(concurso_ativo)) {
      updates.push(`concurso_ativo = $${params.length + 1}`);
      params.push(concurso_ativo);
    }

    if (updates.length === 0) return res.json({ ok: true });

    await pool.query(
      `UPDATE users SET ${updates.join(', ')} WHERE id = $1`,
      params
    );

    res.json({ ok: true });
  } catch (err) {
    console.error('Erro no PUT /me:', err);
    res.status(500).json({ error: 'Erro interno do servidor' });
  }
});

// ── 404 ────────────────────────────────────────────────────────
app.use((req, res) => {
  res.status(404).json({ error: 'Rota não encontrada' });
});

// ── Error handler ──────────────────────────────────────────────
app.use((err, req, res, next) => {
  console.error('Erro não tratado:', err);
  res.status(500).json({ error: 'Erro interno do servidor' });
});

// ── Start ──────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`🚀 Servidor rodando na porta ${PORT}`);
  console.log(`   Health: http://localhost:${PORT}/api/health`);
});
