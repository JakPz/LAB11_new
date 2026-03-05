import { Router, Request, Response } from "express";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import { User } from "../models/User";

const router = Router();

// --- Page Rendering Routes (GET) ---

router.get("/register", (req: Request, res: Response) => {
  res.render("register"); 
});

router.get("/login", (req: Request, res: Response) => {
  res.render("login");
});

router.get("/profile", (req: Request, res: Response) => {
  const token = req.cookies.token;
  if (!token) return res.redirect("/login");
  
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET!) as any;
    res.render("profile", { user: decoded }); 
  } catch (err) {
    res.clearCookie("token");
    res.redirect("/login");
  }
});

// --- Logic Routes (POST) ---

router.post("/register", async (req: Request, res: Response) => {
  try {
    const { email, password } = req.body as { email: string; password: string };
    const existingUser = await User.findOne({ email });
    if (existingUser) return res.status(400).send("Email already exists");

    const passwordHash = await bcrypt.hash(password, 10);
    await User.create({ email, passwordHash });
    
    res.redirect("/login"); 
  } catch (err) {
    res.status(500).send("Error creating account");
  }
});

router.post("/login", async (req: Request, res: Response) => {
  const { email, password } = req.body as { email: string; password: string };
  const user = await User.findOne({ email });
  
  if (!user) return res.redirect("/login?err=invalid");
  
  const ok = await bcrypt.compare(password, (user as any).passwordHash);
  if (!ok) return res.redirect("/login?err=invalid");

  const token = jwt.sign(
    { userId: user._id.toString(), email },
    process.env.JWT_SECRET!,
    { expiresIn: "2h" }
  );

  res.cookie("token", token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    maxAge: 2 * 60 * 60 * 1000,
  });

  res.redirect("/profile");
});

router.post("/logout", (req: Request, res: Response) => {
  res.clearCookie("token");
  res.redirect("/login");
});

export default router;