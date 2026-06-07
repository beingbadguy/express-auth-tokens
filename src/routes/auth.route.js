import { Router } from "express";

import {
  signupUser,
  logoutUser,
  loginUser,
  getMyProfile,
  rotateRefreshToken,
  changePassword,
} from "../controllers/auth.controller.js";
import { authProtectedMiddleware } from "../middlewares/auth.middleware.js";
import { rateLimiterMiddleware } from "../utils/rateLimiter.js";

const router = Router();

router.post("/signup", signupUser);
router.post("/logout", authProtectedMiddleware, logoutUser);
router.post("/login", loginUser);
router.get(
  "/get-me",
  authProtectedMiddleware,
  rateLimiterMiddleware,
  getMyProfile,
);
router.post("/refresh-token", rotateRefreshToken);
router.post("/change-password", authProtectedMiddleware, changePassword);

export default router;
