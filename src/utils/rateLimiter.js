const requests = new Map();

export const rateLimiterMiddleware = (req, res, next) => {
  const ip = req.ip;
  const currentTime = Date.now();
  const windowMs = 15 * 60 * 60 * 1000;
  const limit = 5;

  // check kro exisit krta hai
  if (!requests.has(ip)) {
    requests.set(ip, {
      count: 1,
      startTime: currentTime,
    });
    return next();
  }

  const data = requests.get(ip);
  if (currentTime - data.startTime > windowMs) {
    requests.set(ip, {
      count: 1,
      startTime: currentTime,
    });
    return next();
  }

  data.count++;

  if (data.count > limit) {
    return res.status(429).json({
      success: false,
      message: "Too many requests",
    });
  }
  next();
};
