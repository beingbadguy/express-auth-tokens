import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import cookieParser from "cookie-parser";
import connectDatabase from "./services/db.js";
import authRoutes from "./routes/auth.route.js";

dotenv.config();

const app = express();
const PORT = process.env.PORT || 5000;

// middlwares
app.use(express.json());
app.use(cookieParser());

app.use(
  cors({
    origin: "http://localhost:3000",
    credentials: true,
  }),
);

app.use("/api/auth", authRoutes);

app.get("/", (req, res) => {
  res.json({
    success: true,
    message: "Server is running",
    status: 200,
  });
});

function startServer() {
  try {
    app.listen(PORT, () => {
      connectDatabase();
      console.log(`Server started listenig on port :  ${PORT}`);
    });
  } catch (error) {
    console.log("SERVER ERROR: ", error);
  }
}

startServer();
