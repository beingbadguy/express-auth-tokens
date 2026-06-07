import { prisma } from "../services/db.js";
import bcrypt from "bcryptjs";
import { generateTokenAndSetCookie } from "../utils/generateToken.js";
import { generateRefreshToken } from "../utils/refreshToken.js";
import jwt from "jsonwebtoken";

export const signupUser = async (req, res) => {

  try {
    const { name, email, password } = req.body;

    //check if the name and email and password is there
    const missingFields = [];
    if (!name) missingFields.push("name");
    if (!email) missingFields.push("email");
    if (!password) missingFields.push("password");
    if (missingFields.length > 0) {
      return res.status(400).json({
        success: false,
        message: `Missing fields: ${missingFields.join(", ")}`,
      });
    }

    // check if the length of the password is greater than 6
    if (password && password.length < 6) {
      return res.status(400).json({
        success: false,
        message: "Password must be greater than 6 characters.",
      });
    }
    // check if the email is valid using regex
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
      return res.status(400).json({
        success: false,
        message: "Invalid email format.",
      });
    }

    // check if the user already exists with this email

    const user = await prisma.user.findUnique({
      where: {
        email: email,
      },
    });
    if (user) {
      return res.status(400).json({
        success: false,
        message: "User already exists.",
      });
    }
    // hash the password
    const hashedPassword = await bcrypt.hash(password, 10);

    if (!hashedPassword) {
      return res.status(400).json({
        success: false,
        message: "Signup: Something went wrong",
      });
    }
    // save in the db
    const createdUser = await prisma.user.create({
      data: {
        name,
        email,
        password: hashedPassword,
      },
    });
    // create token and cookie
    await generateTokenAndSetCookie(res, createdUser);
    const refreshToken = await generateRefreshToken(res, createdUser);

    if (!refreshToken) {
      return res.status(401).json({
        success: false,
        message: "Failed to signup.",
      });
    }
    const hashedRefreshToken = await bcrypt.hash(refreshToken, 10);

    const updatedUser = await prisma.user.update({
      where: {
        id: createdUser?.id,
      },
      data: {
        refreshToken: hashedRefreshToken,
      },
    });

    return res.status(200).json({
      success: true,
      message: "Signup Successfull",
      data: {
        user: {
          id: updatedUser?.id,
          name: updatedUser?.name,
          email: updatedUser?.email,
        },
      },
    });
  } catch (error) {
    console.error("Signup Error: ", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

export const logoutUser = async (req, res) => {
  try {
    res.clearCookie("accessToken", {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "strict",
    });
    res.clearCookie("refreshToken", {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "strict",
    });

    await prisma.user.update({
      where: {
        id: req.user.id,
      },
      data: {
        refreshToken: null,
      },
    });

    return res.status(200).json({
      success: true,
      message: "User logged out successfully.",
    });
  } catch (error) {
    console.log("Logout Error: ", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

export const loginUser = async (req, res) => {
  try {
    const { email, password } = req.body;
    const missingFields = [];
    if (!email) missingFields.push("email");
    if (!password) missingFields.push("password");

    if (missingFields.length > 0) {
      return res.status(400).json({
        success: false,
        message: `Missing Fields : ${missingFields.join(", ")}`,
      });
    }

    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email) || password.length < 6) {
      return res.status(400).json({
        success: false,
        message: "Invalid Credentials",
      });
    }

    const user = await prisma.user.findUnique({
      where: {
        email: email,
      },
    });
    if (!user) {
      return res.status(401).json({
        success: false,
        message: "User doesn't Exist.",
      });
    }

    const passwordMatched = await bcrypt.compare(password, user?.password);
    if (!passwordMatched) {
      return res.status(401).json({
        success: false,
        message: "Invalid Credentails",
      });
    }

    await generateTokenAndSetCookie(res, user);
    const refreshToken = await generateRefreshToken(res, user);

    if (!refreshToken) {
      return res.status(401).json({
        success: false,
        message: "Failed to signup.",
      });
    }
    const hashedRefreshToken = await bcrypt.hash(refreshToken, 10);

    const updatedUser = await prisma.user.update({
      where: {
        id: user?.id,
      },
      data: {
        refreshToken: hashedRefreshToken,
      },
    });

    return res.status(200).json({
      success: true,
      message: "User Logged In Successfully.",
      data: {
        user: {
          id: updatedUser?.id,
          name: updatedUser?.name,
          email: updatedUser?.email,
        },
      },
    });
  } catch (error) {
    console.log("Login Error: ", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

export const getMyProfile = async (req, res) => {
  try {
    const { id } = req.user;
    if (!id) {
      return res.status(401).json({
        success: false,
        message: "Unauthorized",
      });
    }

    const user = await prisma.user.findUnique({
      where: {
        id: id,
      },
    });
    if (!user) {
      return res.status(404).json({
        success: false,
        message: "User not found",
      });
    }
    return res.status(200).json({
      success: true,
      message: "User details fetched successfully.",
      data: {
        user: {
          id: user?.id,
          name: user?.name,
          email: user?.email,
        },
      },
    });
  } catch (error) {
    console.log("Me Route Error: ", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

export const rotateRefreshToken = async (req, res) => {
  try {
    const refreshToken = req.cookies.refreshToken;
    if (!refreshToken) {
      return res.status(401).json({
        success: false,
        message: "Unauthorized 1",
      });
    }

    // check if the refresh token is valid

    let decoded;

    try {
      decoded = jwt.verify(refreshToken, process.env.REFRESH_TOKEN_SECRET);
    } catch {
      return res.status(401).json({
        success: false,
        message: "Invalid or expired refresh token",
      });
    }

    if (!decoded || !decoded.userId) {
      return res.status(401).json({
        success: false,
        message: "Unauthorized 2",
      });
    }

    const user = await prisma.user.findUnique({
      where: {
        id: decoded.userId,
      },
    });
    if (!user) {
      return res.status(401).json({
        success: false,
        message: "Unauthorized",
      });
    }

    if (!user?.refreshToken) {
      return res.status(401).json({
        success: false,
        message: "Unauthorized 3",
      });
    }

    // match if the db and this is same refresh token by comparing the hashed version of the refresh token in the db and the refresh token in the cookie

    const refreshTokenMatch = await bcrypt.compare(
      refreshToken,
      user?.refreshToken,
    );
    if (!refreshTokenMatch) {
      return res.status(401).json({
        success: false,
        message: "Unauthorized 4",
      });
    }

    // generate tokena nd cookies and update the hashed refresh token in the db
    await generateTokenAndSetCookie(res, user);
    const newRefreshToken = await generateRefreshToken(res, user);

    if (!newRefreshToken) {
      return res.status(401).json({
        success: false,
        message: "Failed to signup.",
      });
    }
    const hashedRefreshToken = await bcrypt.hash(newRefreshToken, 10);

    const updatedUser = await prisma.user.update({
      where: {
        id: user?.id,
      },
      data: {
        refreshToken: hashedRefreshToken,
      },
    });

    return res.status(200).json({
      success: true,
      message: "Refresh token route is working.",
    });
  } catch (error) {
    console.log("Refresh Token Error: ", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

export const changePassword = async (req, res) => {
  try {
    const { id } = req.user;
    if (!id) {
      return res.status(401).json({
        success: false,
        message: "Unauthorized 1",
      });
    }
    const { oldPassword, newPassword } = req.body;
    if (!oldPassword || !newPassword) {
      return res.status(400).json({
        success: false,
        message: "Old password and new password are required.",
      });
    }

    const user = await prisma.user.findUnique({
      where: {
        id: id,
      },
    });
    if (!user) {
      return res.status(404).json({
        success: false,
        message: "User not found",
      });
    }
    const passwordMatched = await bcrypt.compare(oldPassword, user?.password);
    if (!passwordMatched) {
      return res.status(401).json({
        success: false,
        message: "Old password is incorrect.",
      });
    }
    const hashedNewPassword = await bcrypt.hash(newPassword, 10);

    if (!hashedNewPassword) {
      return res.status(401).json({
        success: false,
        message: "Failed to signup.",
      });
    }
    await generateTokenAndSetCookie(res, user);
    const refreshToken = await generateRefreshToken(res, user);

    if (!refreshToken) {
      return res.status(401).json({
        success: false,
        message: "Failed to signup.",
      });
    }

    const hashedRefreshToken = await bcrypt.hash(refreshToken, 10);

    await prisma.user.update({
      where: {
        id: id,
      },
      data: {
        refreshToken: hashedRefreshToken,
        password: hashedNewPassword,
      },
    });


    return res.status(200).json({
      success: true,
      message: "Password changed successfully.",
    });
  } catch (error) {
    console.log("Change Password Error: ", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};
