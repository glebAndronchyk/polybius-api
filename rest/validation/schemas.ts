import { z } from "zod";

export const RegisterSchema = z.object({
  name: z.string().min(3, "Name must be at least 3 characters").max(50, "Name must be at most 50 characters"),
  password: z.string().min(6, "Password must be at least 6 characters").max(100, "Password must be at most 100 characters")
});

export const LoginSchema = z.object({
  name: z.string().min(3).max(50),
  password: z.string().min(6).max(100),
  sessionId: z.string().uuid("Invalid session ID format")
});

export const RefreshTokenSchema = z.object({
  refreshToken: z.string().min(10, "Invalid refresh token")
});

export const SaveDataSchema = z.object({});

export const GetDataSchema = z.object({
});

export const LogoutSchema = z.object({
  refreshToken: z.string().min(10).optional()
});
