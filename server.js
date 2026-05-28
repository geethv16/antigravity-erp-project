const express = require('express');
const cors = require('cors');
const morgan = require('morgan');
const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = 'aura-hub-secret-key-1337-elite';
const DB_FILE = path.join(__dirname, 'db.json');

// Middleware
app.use(cors());
app.use(express.json());
app.use(morgan('dev'));

// Database initialization
function initDB() {
  if (!fs.existsSync(DB_FILE)) {
    const initialData = {
      users: [],
      tickets: [],
      chatSessions: {},
      invoices: [],
      apiLogs: {}
    };
    fs.writeFileSync(DB_FILE, JSON.stringify(initialData, null, 2), 'utf-8');
  }
}

// Database helper functions
function readDB() {
  initDB();
  const data = fs.readFileSync(DB_FILE, 'utf-8');
  return JSON.parse(data);
}

function writeDB(data) {
  fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2), 'utf-8');
}

// Express JWT Auth Middleware
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) return res.status(401).json({ error: 'Access token missing' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Token is invalid or expired' });
    req.user = user;
    next();
  });
}

// Initialize on server start
initDB();

// ----------------------------------------------------
// AUTH ENDPOINTS
// ----------------------------------------------------

app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, password } = req.body;
    if (!name || !email || !password) {
      return res.status(400).json({ error: 'Please provide name, email, and password' });
    }

    const db = readDB();
    const userExists = db.users.find(u => u.email.toLowerCase() === email.toLowerCase());
    
    if (userExists) {
      return res.status(400).json({ error: 'Email already registered' });
    }

    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);

    const newUser = {
      id: 'usr_' + Math.random().toString(36).substr(2, 9),
      name,
      email: email.toLowerCase(),
      password: hashedPassword,
      apiKey: '',
      subscription: {
        status: 'inactive',
        plan: 'Free Trial',
        billingCycle: 'monthly',
        expiresAt: new Date(Date.now() + 14 * 24 * 60 * 60 * 1000).toISOString() // 14 days trial
      },
      balance: 0.00,
      apiLimit: 1000,
      apiUsage: 0,
      createdAt: new Date().toISOString()
    };

    db.users.push(newUser);
    writeDB(db);

    const token = jwt.sign({ id: newUser.id, email: newUser.email }, JWT_SECRET, { expiresIn: '24h' });
    
    // Remove password from returned user object
    const { password: _, ...userWithoutPassword } = newUser;
    res.status(201).json({ message: 'User registered successfully', token, user: userWithoutPassword });
  } catch (error) {
    res.status(500).json({ error: 'Registration failed. Server error.' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: 'Please provide email and password' });
    }

    const db = readDB();
    const user = db.users.find(u => u.email.toLowerCase() === email.toLowerCase());

    if (!user) {
      return res.status(400).json({ error: 'Invalid email or password' });
    }

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(400).json({ error: 'Invalid email or password' });
    }

    const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '24h' });

    const { password: _, ...userWithoutPassword } = user;
    res.status(200).json({ message: 'Login successful', token, user: userWithoutPassword });
  } catch (error) {
    res.status(500).json({ error: 'Login failed. Server error.' });
  }
});

app.get('/api/auth/me', authenticateToken, (req, res) => {
  try {
    const db = readDB();
    const user = db.users.find(u => u.id === req.user.id);
    if (!user) return res.status(404).json({ error: 'User not found' });

    const { password: _, ...userWithoutPassword } = user;
    res.status(200).json({ user: userWithoutPassword });
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch user. Server error.' });
  }
});

// ----------------------------------------------------
// PROFILE & API KEY ENDPOINTS
// ----------------------------------------------------

app.put('/api/profile/update', authenticateToken, (req, res) => {
  try {
    const { name, email } = req.body;
    const db = readDB();
    const userIdx = db.users.findIndex(u => u.id === req.user.id);

    if (userIdx === -1) return res.status(404).json({ error: 'User not found' });

    if (email && email.toLowerCase() !== db.users[userIdx].email) {
      const emailTaken = db.users.find(u => u.email.toLowerCase() === email.toLowerCase());
      if (emailTaken) return res.status(400).json({ error: 'Email already in use' });
      db.users[userIdx].email = email.toLowerCase();
    }

    if (name) db.users[userIdx].name = name;

    writeDB(db);

    const { password: _, ...userWithoutPassword } = db.users[userIdx];
    res.status(200).json({ message: 'Profile updated successfully', user: userWithoutPassword });
  } catch (error) {
    res.status(500).json({ error: 'Failed to update profile' });
  }
});

app.post('/api/profile/api-key', authenticateToken, (req, res) => {
  try {
    const db = readDB();
    const userIdx = db.users.findIndex(u => u.id === req.user.id);

    if (userIdx === -1) return res.status(404).json({ error: 'User not found' });

    // Generate prefix-based api key
    const newKey = 'aura_' + Math.random().toString(36).substr(2, 6) + '_' + Math.random().toString(36).substr(2, 12);
    db.users[userIdx].apiKey = newKey;
    
    // Initialize API log structure for this user
    if (!db.apiLogs[newKey]) {
      db.apiLogs[newKey] = [];
    }

    writeDB(db);
    res.status(200).json({ apiKey: newKey });
  } catch (error) {
    res.status(500).json({ error: 'Failed to generate API Key' });
  }
});

// ----------------------------------------------------
// BILLING & SUBSCRIPTIONS ENDPOINTS
// ----------------------------------------------------

app.post('/api/billing/subscribe', authenticateToken, (req, res) => {
  try {
    const { plan, billingCycle } = req.body;
    if (!plan || !billingCycle) {
      return res.status(400).json({ error: 'Plan and billing cycle are required' });
    }

    const db = readDB();
    const userIdx = db.users.findIndex(u => u.id === req.user.id);
    if (userIdx === -1) return res.status(404).json({ error: 'User not found' });

    let price = 0;
    let apiLimit = 1000;
    if (plan === 'Pro') {
      price = billingCycle === 'annual' ? 348 : 39;
      apiLimit = 50000;
    } else if (plan === 'Enterprise') {
      price = billingCycle === 'annual' ? 1068 : 119;
      apiLimit = 1000000;
    } else {
      price = 0;
      apiLimit = 1000;
    }

    // Update user sub details
    db.users[userIdx].subscription = {
      status: plan === 'Free Trial' ? 'inactive' : 'active',
      plan,
      billingCycle,
      expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString()
    };
    db.users[userIdx].apiLimit = apiLimit;

    // Generate Invoice
    if (price > 0) {
      const invoice = {
        id: 'inv_' + Math.random().toString(36).substr(2, 9).toUpperCase(),
        userId: req.user.id,
        amount: price,
        status: 'paid',
        date: new Date().toISOString(),
        planName: plan,
        billingCycle
      };
      db.invoices.push(invoice);
    }

    writeDB(db);
    const { password: _, ...userWithoutPassword } = db.users[userIdx];
    res.status(200).json({ message: `Successfully subscribed to ${plan} plan`, user: userWithoutPassword });
  } catch (error) {
    res.status(500).json({ error: 'Failed to update subscription' });
  }
});

app.get('/api/billing/invoices', authenticateToken, (req, res) => {
  try {
    const db = readDB();
    const invoices = db.invoices.filter(i => i.userId === req.user.id);
    res.status(200).json({ invoices });
  } catch (error) {
    res.status(500).json({ error: 'Failed to load invoices' });
  }
});

// ----------------------------------------------------
// SUPPORT TICKETS ENDPOINTS
// ----------------------------------------------------

app.get('/api/tickets', authenticateToken, (req, res) => {
  try {
    const db = readDB();
    const tickets = db.tickets.filter(t => t.userId === req.user.id);
    res.status(200).json({ tickets });
  } catch (error) {
    res.status(500).json({ error: 'Failed to load tickets' });
  }
});

app.post('/api/tickets', authenticateToken, (req, res) => {
  try {
    const { title, description, priority } = req.body;
    if (!title || !description) {
      return res.status(400).json({ error: 'Title and description are required' });
    }

    const db = readDB();
    const newTicket = {
      id: 'tkt_' + Math.random().toString(36).substr(2, 9),
      userId: req.user.id,
      title,
      description,
      status: 'open',
      priority: priority || 'medium',
      createdAt: new Date().toISOString(),
      messages: [
        {
          id: 'msg_' + Math.random().toString(36).substr(2, 9),
          sender: 'user',
          senderName: 'You',
          message: description,
          createdAt: new Date().toISOString()
        }
      ]
    };

    db.tickets.push(newTicket);
    writeDB(db);
    res.status(201).json({ message: 'Ticket created successfully', ticket: newTicket });
  } catch (error) {
    res.status(500).json({ error: 'Failed to create support ticket' });
  }
});

app.post('/api/tickets/:id/reply', authenticateToken, (req, res) => {
  try {
    const { message } = req.body;
    const ticketId = req.params.id;

    if (!message) return res.status(400).json({ error: 'Message is required' });

    const db = readDB();
    const ticketIdx = db.tickets.findIndex(t => t.id === ticketId && t.userId === req.user.id);

    if (ticketIdx === -1) return res.status(404).json({ error: 'Ticket not found' });

    const user = db.users.find(u => u.id === req.user.id);

    // User message
    const userMessage = {
      id: 'msg_' + Math.random().toString(36).substr(2, 9),
      sender: 'user',
      senderName: user ? user.name : 'Customer',
      message,
      createdAt: new Date().toISOString()
    };
    db.tickets[ticketIdx].messages.push(userMessage);
    db.tickets[ticketIdx].status = 'open';

    // Save and prepare response simulation
    writeDB(db);

    // Dynamic support response simulation (after 1 sec mock delay on client)
    setTimeout(() => {
      const liveDb = readDB();
      const liveTicketIdx = liveDb.tickets.findIndex(t => t.id === ticketId);
      if (liveTicketIdx !== -1) {
        const supportAgents = ['Aura Engineer Max', 'Elena from Support', 'Developer Support Ken'];
        const chosenAgent = supportAgents[Math.floor(Math.random() * supportAgents.length)];
        
        const agentMessage = {
          id: 'msg_' + Math.random().toString(36).substr(2, 9),
          sender: 'agent',
          senderName: chosenAgent,
          message: `Thank you for your message. I have reviewed your concern regarding "${liveDb.tickets[liveTicketIdx].title}". Our technical team is actively investigating this, and I'll keep you posted right here with updates.`,
          createdAt: new Date().toISOString()
        };

        liveDb.tickets[liveTicketIdx].messages.push(agentMessage);
        liveDb.tickets[liveTicketIdx].status = 'in_progress';
        writeDB(liveDb);
      }
    }, 1500);

    res.status(200).json({ ticket: db.tickets[ticketIdx] });
  } catch (error) {
    res.status(500).json({ error: 'Failed to post ticket reply' });
  }
});

// ----------------------------------------------------
// LIVE MOCK PERSISTENT CHAT SUPPORT ENDPOINTS
// ----------------------------------------------------

app.get('/api/chat', authenticateToken, (req, res) => {
  try {
    const db = readDB();
    const chat = db.chatSessions[req.user.id] || [
      {
        sender: 'agent',
        message: 'Hello! Welcome to Aura Support. How can I assist you with your subscription, APIs, or settings today?',
        timestamp: new Date().toISOString()
      }
    ];
    res.status(200).json({ chat });
  } catch (error) {
    res.status(500).json({ error: 'Failed to retrieve chat session' });
  }
});

app.post('/api/chat', authenticateToken, (req, res) => {
  try {
    const { message } = req.body;
    if (!message) return res.status(400).json({ error: 'Message cannot be empty' });

    const db = readDB();
    if (!db.chatSessions[req.user.id]) {
      db.chatSessions[req.user.id] = [
        {
          sender: 'agent',
          message: 'Hello! Welcome to Aura Support. How can I assist you with your subscription, APIs, or settings today?',
          timestamp: new Date(Date.now() - 60000).toISOString()
        }
      ];
    }

    const chatHistory = db.chatSessions[req.user.id];
    const userMsg = {
      sender: 'user',
      message,
      timestamp: new Date().toISOString()
    };
    chatHistory.push(userMsg);

    // Advanced dynamic chatbot response processing user keywords
    let reply = "I understand you have a question. Our engineers have been notified, and we will get back to you soon. Is there anything else I can clarify?";
    const msgLower = message.toLowerCase();

    if (msgLower.includes('api') || msgLower.includes('key') || msgLower.includes('developer')) {
      reply = "To manage your developer settings or generate a secret key, navigate to the Developer Console tab in your sidebar. You can generate a new secret token and use our live API Query simulator to run instant mock requests!";
    } else if (msgLower.includes('pricing') || msgLower.includes('plan') || msgLower.includes('upgrade') || msgLower.includes('billing') || msgLower.includes('invoice')) {
      reply = "Our active billing plans (Pro and Enterprise) can be reviewed in the Billing & Subscriptions portal. Standard plans are available on both monthly and annual rates. We accept all major cards, and receipt invoices will be auto-generated in your invoice log below the pricing table.";
    } else if (msgLower.includes('ticket') || msgLower.includes('support') || msgLower.includes('bug')) {
      reply = "If you have a complex technical bug or service interruption, you can create a high-priority ticket in the 'Support Tickets' panel to your left. A support engineer will review the log details and respond directly inside the ticket timeline.";
    } else if (msgLower.includes('hello') || msgLower.includes('hi') || msgLower.includes('hey')) {
      reply = "Hello there! Hope you are having a productive day. How can I help you navigate the Aura Hub dashboard or settings?";
    } else if (msgLower.includes('performance') || msgLower.includes('limit') || msgLower.includes('usage') || msgLower.includes('traffic')) {
      reply = "Your current account API throughput limit is linked directly to your subscription level. Check your primary Analytics dashboard for current visual graphs of your total traffic allocations and rate performance!";
    }

    const agentMsg = {
      sender: 'agent',
      message: reply,
      timestamp: new Date(Date.now() + 500).toISOString()
    };
    chatHistory.push(agentMsg);
    
    db.chatSessions[req.user.id] = chatHistory;
    writeDB(db);

    res.status(200).json({ chat: chatHistory });
  } catch (error) {
    res.status(500).json({ error: 'Failed to process chat message' });
  }
});

app.delete('/api/chat', authenticateToken, (req, res) => {
  try {
    const db = readDB();
    db.chatSessions[req.user.id] = [
      {
        sender: 'agent',
        message: 'Chat session reset. How can I assist you with your subscription, APIs, or settings today?',
        timestamp: new Date().toISOString()
      }
    ];
    writeDB(db);
    res.status(200).json({ chat: db.chatSessions[req.user.id] });
  } catch (error) {
    res.status(500).json({ error: 'Failed to reset chat history' });
  }
});

// ----------------------------------------------------
// DEVELOPER INTERACTIVE GATEWAY API
// ----------------------------------------------------

// Developer Gateway Endpoint - requires a valid API Key passed via 'x-api-key' custom header
app.all('/api/developer/gateway', (req, res) => {
  try {
    const apiKey = req.header('x-api-key');

    if (!apiKey) {
      return res.status(401).json({
        success: false,
        error: 'Unauthorized',
        message: 'No x-api-key header was provided. Generate a secret key in your Developer Console and attach it to your headers.'
      });
    }

    const db = readDB();
    const userIdx = db.users.findIndex(u => u.apiKey === apiKey);

    if (userIdx === -1) {
      return res.status(401).json({
        success: false,
        error: 'Unauthorized',
        message: 'The x-api-key provided is invalid. Please double-check your Developer Console credentials.'
      });
    }

    const user = db.users[userIdx];

    // Check rate limit
    if (user.apiUsage >= user.apiLimit) {
      // Create request log in DB
      const log = {
        timestamp: new Date().toISOString(),
        method: req.method,
        endpoint: '/api/developer/gateway',
        status: 429,
        ip: req.ip
      };
      if (!db.apiLogs[apiKey]) db.apiLogs[apiKey] = [];
      db.apiLogs[apiKey].push(log);
      writeDB(db);

      return res.status(429).json({
        success: false,
        error: 'Rate Limit Exceeded',
        message: `Your account limit of ${user.apiLimit} monthly requests has been reached. Please upgrade your active subscription in the Billing panel to access high-volume quotas.`
      });
    }

    // Success response! Increment usage & log it
    db.users[userIdx].apiUsage += 1;

    const log = {
      timestamp: new Date().toISOString(),
      method: req.method,
      endpoint: '/api/developer/gateway',
      status: 200,
      ip: req.ip
    };
    if (!db.apiLogs[apiKey]) db.apiLogs[apiKey] = [];
    db.apiLogs[apiKey].push(log);
    writeDB(db);

    // Premium realistic telemetry response
    res.status(200).json({
      success: true,
      authenticated_user: {
        id: user.id,
        name: user.name,
        plan: user.subscription.plan,
        usage_progress: `${db.users[userIdx].apiUsage} / ${user.apiLimit} requests`
      },
      system_telemetry: {
        server_status: 'online',
        ping_ms: Math.floor(Math.random() * 45) + 5,
        uptime_seconds: Math.floor(process.uptime()),
        load_average: [0.12, 0.08, 0.05]
      },
      premium_data_feed: {
        conversion_rate_percent: (Math.random() * (4.2 - 1.8) + 1.8).toFixed(2),
        total_clicks_today: Math.floor(Math.random() * 1500) + 800,
        cart_abandonment_rate: '22.4%',
        active_regions: ['North America', 'Western Europe', 'East Asia'],
        timestamp: new Date().toISOString()
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, error: 'Internal gateway exception' });
  }
});

// Get user API logs
app.get('/api/developer/logs', authenticateToken, (req, res) => {
  try {
    const db = readDB();
    const user = db.users.find(u => u.id === req.user.id);
    if (!user) return res.status(404).json({ error: 'User not found' });

    const apiKey = user.apiKey;
    const logs = (apiKey && db.apiLogs[apiKey]) ? db.apiLogs[apiKey] : [];
    
    // Return only the last 30 logs sorted by newest
    const sortedLogs = [...logs].reverse().slice(0, 30);
    res.status(200).json({ logs: sortedLogs });
  } catch (error) {
    res.status(500).json({ error: 'Failed to retrieve api logs' });
  }
});

// Start listening
app.listen(PORT, () => {
  console.log(`====================================================`);
  console.log(`Aura Service API running on http://localhost:${PORT}`);
  console.log(`Local file database initialized at: ${DB_FILE}`);
  console.log(`====================================================`);
});
