import jwt from "jsonwebtoken";

export const generateTokenAndSetCookie = async (res, user) => {
  const accessToken = jwt.sign(
    {
      userId: user?.id,
    },
    process.env.ACCESS_TOKEN_SECRET,
    {
      expiresIn: "15m",
    },
  );

  res.cookie("accessToken", accessToken, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    maxAge: 15 * 60 * 1000,
  });
  return accessToken;
};


