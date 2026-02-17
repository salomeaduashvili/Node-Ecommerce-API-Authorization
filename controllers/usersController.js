import { PrismaClient } from "@prisma/client";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";

const prisma = new PrismaClient();

async function getAllUsers(req, res) {
  try {
    const users = await prisma.users.findMany({
      include: { roles: { select: { name: true } } },
    });
    res.json(users);
  } catch (err) {
    console.error("Error executing query", err.stack);
    res.status(500).json({ error: "Internal Server Error" });
  }
}

async function getUserById(req, res) {
  try {
    const { id } = req.params;
    const user = await prisma.users.findUnique({
      where: { id: parseInt(id) },

      include: { roles: { select: { name: true } } },
    });
    if (!user) {
      return res.status(404).json({ message: "user Not Found" });
    }
    res.json(user);
  } catch (error) {
    console.log("Error executing query");
    res.status(500).json({ error: "Internal Server Error" });
  }
}

async function createUser(req, res) {
  try {
    const { firstName, lastName, email, roleId } = req.body;
    const user = await prisma.users.create({
      data: {
        firstName,
        lastName,
        email,
        roleId,
      },
    });
    res.status(201).json(user);
  } catch (error) {
    console.error("Error executing query:", error);
    res.status(500).json({ error: error.message });
  }
}

async function updateUser(req, res) {
  try {
    const { id } = req.params;
    const { firstName, lastName, email } = req.body;
    const user = await prisma.users.update({
      where: { id: parseInt(id) },
      data: { firstName, lastName, email },
    });
    if (!user) {
      return res.status(404).json({ message: "user Not Found" });
    }
    res.json(user);
  } catch (error) {
    console.error("Error executing query:", error);
    res.status(500).json({ error: error.message });
  }
}

async function deleteUser(req, res) {
  try {
    const { id } = req.params;
    const user = await prisma.users.delete({
      where: { id: parseInt(id) },
    });

    if (!user) {
      return res.status(404).json({ message: "user Not Found" });
    }

    res.json({ message: "user deleted successfully" });
  } catch (error) {
    console.error("Error executing query:", error);
    res.status(500).json({ error: error.message });
  }
}

async function signUp(req, res) {
  const { firstName, lastName, email, password } = req.body;
  const hashedPassword = await bcrypt.hash(password, 10);
  const user = await prisma.users.create({
    data: {
      firstName,
      lastName,
      email,
      password: hashedPassword,
    },
  });

  res.status(201).json(user);
}

async function logIn(req, res) {
  const { email, password } = req.body;
  const user = await prisma.users.findUnique({
    where: { email },
    include: { roles: { select: { name: true } } },
  });

  if (!user) {
    return res.status(404).json({ message: "user Not Found" });
  }

  const isPasswordValid = await bcrypt.compare(password, user.password);

  if (!isPasswordValid) {
    return res.status(401).json({ message: "Invalid Password" });
  }

  const token = jwt.sign(
    { id: user.id, roleId: user.roleId },
    process.env.JWT_SECRET,
    {
      expiresIn: "2h",
    },
  );

  res.json({ message: "Login successful", token });
}

async function userProfile(req, res) {
  const { email, password } = req.body;

  const user = await prisma.users.findUnique({
    where: { email },
    include: { roles: { select: { name: true } } },
  });

  if (!user) {
    return res.status(404).json({ message: "user Not Found" });
  }

  const isPasswordValid = await bcrypt.compare(password, user.password);

  if (!isPasswordValid) {
    return res.status(401).json({ message: "Invalid Password" });
  }

  const token = jwt.sign({ id: user.id }, process.env.JWT_SECRET, {
    expiresIn: "2h",
  });

  delete user.password;
  res.json({
    token,
    message: "User profile Information sent successfully",
    user,
  });
}

export {
  getAllUsers,
  getUserById,
  createUser,
  updateUser,
  deleteUser,
  signUp,
  logIn,
  userProfile,
};
