const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const passport = require('passport');
const LocalStrategy = require('passport-local').Strategy;
const JwtStrategy = require('passport-jwt').Strategy;
const ExtractJwt = require('passport-jwt').ExtractJwt;
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const cors = require('cors');
const session = require('express-session');
const MongoStore = require('connect-mongo');
const { body, validationResult } = require('express-validator');
require('dotenv').config();

const app = express();
const port = process.env.PORT || 3000;

// Security middleware
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      imgSrc: ["'self'", "data:", "https:", "http:"],
      scriptSrc: ["'self'"],
      connectSrc: ["'self'", "https://imdb.iamidiotareyoutoo.com", "https://www.omdbapi.com"]
    }
  }
}));

// CORS configuration
app.use(cors({
  origin: process.env.FRONTEND_URL || 'http://localhost:3000',
  credentials: true
}));

// Rate limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // limit each IP to 100 requests per windowMs
  message: 'Too many requests from this IP, please try again later.'
});
app.use('/api/', limiter);

// Auth rate limiting (stricter)
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5, // limit each IP to 5 auth attempts per windowMs
  message: 'Too many authentication attempts, please try again later.'
});

// Middleware
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

// Session configuration
app.use(session({
  secret: process.env.SESSION_SECRET || 'your-secret-key-change-in-production',
  resave: false,
  saveUninitialized: false,
  store: MongoStore.create({
    mongoUrl: process.env.MONGODB_URI || 'mongodb://localhost:27017/cinematic-canvas'
  }),
  cookie: {
    secure: process.env.NODE_ENV === 'production',
    httpOnly: true,
    maxAge: 24 * 60 * 60 * 1000 // 24 hours
  }
}));

// Passport configuration
app.use(passport.initialize());
app.use(passport.session());

// Serve static files
app.use(express.static('.'));

// Database connection
mongoose.connect(process.env.MONGODB_URI || 'mongodb://localhost:27017/cinematic-canvas', {
  useNewUrlParser: true,
  useUnifiedTopology: true,
})
.then(() => console.log('Connected to MongoDB'))
.catch(err => console.error('MongoDB connection error:', err));

// User Schema
const userSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  favorites: [{ type: mongoose.Schema.Types.ObjectId, ref: 'Movie' }],
  searchHistory: [{
    query: String,
    timestamp: { type: Date, default: Date.now }
  }],
  createdAt: { type: Date, default: Date.now },
  lastLogin: { type: Date }
});

const User = mongoose.model('User', userSchema);

// Movie Schema (for caching and favorites)
const movieSchema = new mongoose.Schema({
  imdbId: { type: String, unique: true },
  title: String,
  year: String,
  rating: String,
  genre: String,
  type: String,
  poster: String,
  plot: String,
  director: String,
  actors: String,
  runtime: String,
  language: String,
  cachedAt: { type: Date, default: Date.now }
});

const Movie = mongoose.model('Movie', movieSchema);

// Passport Local Strategy
passport.use(new LocalStrategy({
  usernameField: 'username',
  passwordField: 'password'
}, async (username, password, done) => {
  try {
    const user = await User.findOne({ $or: [{ username }, { email: username }] });
    if (!user) {
      return done(null, false, { message: 'Invalid credentials' });
    }

    const isValidPassword = await bcrypt.compare(password, user.password);
    if (!isValidPassword) {
      return done(null, false, { message: 'Invalid credentials' });
    }

    user.lastLogin = new Date();
    await user.save();

    return done(null, user);
  } catch (error) {
    return done(error);
  }
}));

// JWT Strategy
const jwtOptions = {
  jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
  secretOrKey: process.env.JWT_SECRET || 'jwt-secret-key-change-in-production'
};

passport.use(new JwtStrategy(jwtOptions, async (payload, done) => {
  try {
    const user = await User.findById(payload.id);
    if (user) {
      return done(null, user);
    }
    return done(null, false);
  } catch (error) {
    return done(error, false);
  }
}));

passport.serializeUser((user, done) => {
  done(null, user.id);
});

passport.deserializeUser(async (id, done) => {
  try {
    const user = await User.findById(id);
    done(null, user);
  } catch (error) {
    done(error);
  }
});

// Authentication middleware
const requireAuth = passport.authenticate('jwt', { session: false });

// Routes

// Health check
app.get('/api/health', (req, res) => {
  res.json({ status: 'OK', timestamp: new Date().toISOString() });
});

// Register
app.post('/api/auth/register', authLimiter, [
  body('username').isLength({ min: 3 }).trim().escape(),
  body('email').isEmail().normalizeEmail(),
  body('password').isLength({ min: 6 })
], async (req, res) => {
  try {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const { username, email, password } = req.body;

    // Check if user exists
    const existingUser = await User.findOne({ $or: [{ username }, { email }] });
    if (existingUser) {
      return res.status(400).json({ message: 'User already exists' });
    }

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 12);

    // Create user
    const user = new User({
      username,
      email,
      password: hashedPassword
    });

    await user.save();

    // Generate JWT
    const token = jwt.sign(
      { id: user._id, username: user.username },
      jwtOptions.secretOrKey,
      { expiresIn: '7d' }
    );

    res.status(201).json({
      message: 'User created successfully',
      token,
      user: { id: user._id, username: user.username, email: user.email }
    });
  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({ message: 'Server error' });
  }
});

// Login
app.post('/api/auth/login', authLimiter, [
  body('username').trim().escape(),
  body('password').exists()
], (req, res, next) => {
  passport.authenticate('local', (err, user, info) => {
    if (err) {
      return next(err);
    }
    if (!user) {
      return res.status(401).json({ message: info.message || 'Login failed' });
    }

    req.logIn(user, { session: false }, (err) => {
      if (err) {
        return next(err);
      }

      const token = jwt.sign(
        { id: user._id, username: user.username },
        jwtOptions.secretOrKey,
        { expiresIn: '7d' }
      );

      res.json({
        message: 'Login successful',
        token,
        user: { id: user._id, username: user.username, email: user.email }
      });
    });
  })(req, res, next);
});

// Logout
app.post('/api/auth/logout', requireAuth, (req, res) => {
  res.json({ message: 'Logout successful' });
});

// Get current user
app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json({
    user: {
      id: req.user._id,
      username: req.user.username,
      email: req.user.email,
      favorites: req.user.favorites,
      searchHistory: req.user.searchHistory
    }
  });
});

// Search movies (with caching)
app.get('/api/search', requireAuth, async (req, res) => {
  try {
    const query = req.query.q;
    const v = req.query.v || 1;

    if (!query) {
      return res.status(400).json({ message: 'Query parameter required' });
    }

    // Add to user's search history
    await User.findByIdAndUpdate(req.user._id, {
      $push: {
        searchHistory: {
          query,
          timestamp: new Date()
        }
      }
    });

    // Check cache first
    const cachedMovies = await Movie.find({
      title: { $regex: query, $options: 'i' }
    }).sort({ cachedAt: -1 }).limit(20);

    if (cachedMovies.length > 0) {
      return res.json({ description: cachedMovies, cached: true });
    }

    // Fetch from external API
    const response = await fetch(`https://imdb.iamidiotareyoutoo.com/search?q=${encodeURIComponent(query)}&v=${v}`);
    const data = await response.json();

    // Cache movies
    if (data && data.description) {
      const moviesToCache = data.description.slice(0, 10); // Cache first 10 results
      for (const movie of moviesToCache) {
        try {
          await Movie.findOneAndUpdate(
            { imdbId: movie['#IMDB_ID'] || movie.imdbId },
            {
              imdbId: movie['#IMDB_ID'] || movie.imdbId,
              title: movie['#TITLE'] || movie.title,
              year: movie['#YEAR'] || movie.year,
              rating: movie['#IMDB_RATING'] || movie.rating,
              genre: movie['#GENRE'] || movie.genre,
              type: movie['#TYPE'] || movie.type,
              poster: movie['#IMG_POSTER'] || movie.poster,
              plot: movie['#PLOT'] || movie.plot,
              director: movie['#DIRECTOR'] || movie.director,
              actors: movie['#ACTORS'] || movie.actors,
              runtime: movie['#RUNTIME'] || movie.runtime,
              language: movie['#LANGUAGE'] || movie.language,
              cachedAt: new Date()
            },
            { upsert: true, new: true }
          );
        } catch (cacheError) {
          console.error('Cache error:', cacheError);
        }
      }
    }

    res.json(data);
  } catch (error) {
    console.error('Search error:', error);
    res.status(500).json({ error: 'Failed to fetch movie data' });
  }
});

// Add to favorites
app.post('/api/favorites', requireAuth, [
  body('movieId').exists()
], async (req, res) => {
  try {
    const { movieId } = req.body;

    // Check if movie exists in cache or create it
    let movie = await Movie.findOne({ imdbId: movieId });
    if (!movie) {
      // If not cached, we could fetch details, but for now just create a reference
      movie = new Movie({ imdbId: movieId });
      await movie.save();
    }

    // Add to user's favorites if not already there
    const user = await User.findById(req.user._id);
    if (!user.favorites.includes(movie._id)) {
      user.favorites.push(movie._id);
      await user.save();
    }

    res.json({ message: 'Added to favorites', favorites: user.favorites });
  } catch (error) {
    console.error('Favorites error:', error);
    res.status(500).json({ message: 'Server error' });
  }
});

// Remove from favorites
app.delete('/api/favorites/:movieId', requireAuth, async (req, res) => {
  try {
    const { movieId } = req.params;

    const movie = await Movie.findOne({ imdbId: movieId });
    if (!movie) {
      return res.status(404).json({ message: 'Movie not found' });
    }

    await User.findByIdAndUpdate(req.user._id, {
      $pull: { favorites: movie._id }
    });

    res.json({ message: 'Removed from favorites' });
  } catch (error) {
    console.error('Remove favorites error:', error);
    res.status(500).json({ message: 'Server error' });
  }
});

// Get user's favorites
app.get('/api/favorites', requireAuth, async (req, res) => {
  try {
    const user = await User.findById(req.user._id).populate('favorites');
    res.json({ favorites: user.favorites });
  } catch (error) {
    console.error('Get favorites error:', error);
    res.status(500).json({ message: 'Server error' });
  }
});

// Get search history
app.get('/api/search-history', requireAuth, async (req, res) => {
  try {
    const user = await User.findById(req.user._id);
    res.json({ searchHistory: user.searchHistory.slice(-10) }); // Last 10 searches
  } catch (error) {
    console.error('Search history error:', error);
    res.status(500).json({ message: 'Server error' });
  }
});

// Clear search history
app.delete('/api/search-history', requireAuth, async (req, res) => {
  try {
    await User.findByIdAndUpdate(req.user._id, { $set: { searchHistory: [] } });
    res.json({ message: 'Search history cleared' });
  } catch (error) {
    console.error('Clear search history error:', error);
    res.status(500).json({ message: 'Server error' });
  }
});

// Proxy for OMDB API (with rate limiting)
app.get('/api/omdb', requireAuth, async (req, res) => {
  try {
    const i = req.query.i;
    const apikey = req.query.apikey;

    if (!i || !apikey) {
      return res.status(400).json({ message: 'IMDB ID and API key required' });
    }

    const response = await fetch(`https://www.omdbapi.com/?i=${i}&apikey=${apikey}`);
    const data = await response.json();
    res.json(data);
  } catch (error) {
    console.error('OMDB error:', error);
    res.status(500).json({ error: 'Failed to fetch rating data' });
  }
});

// Error handling middleware
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ message: 'Something went wrong!' });
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({ message: 'Route not found' });
});

app.listen(port, () => {
  console.log(`Secure Cinematic Canvas server running at http://localhost:${port}`);
  console.log('Security features enabled: Authentication, Rate limiting, HTTPS headers');
  console.log('Database: MongoDB with caching and user management');
});