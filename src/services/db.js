import { PrismaClient } from "../generated/prisma/index.js";

const prisma = new PrismaClient();

async function connectDatabase() {
  try {
    await prisma.$connect();
    console.log("Database connected");
  } catch (error) {
    console.error("Error connecting to database:", error);
  }
}

export { prisma };
export default connectDatabase;
