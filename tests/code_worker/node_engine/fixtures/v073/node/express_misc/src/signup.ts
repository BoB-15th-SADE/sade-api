import { Router, Request, Response } from 'express';
import { plainToInstance } from 'class-transformer';
import { validate } from 'class-validator';
import { SignupDto } from './dto';
export const signup = Router();
signup.post('/signup', async (req: Request, res: Response) => {
  const dto = plainToInstance(SignupDto, req.body);
  const errors = await validate(dto);
  if (errors.length) return res.status(400).json({ errors });
  return res.status(201).json({ ok: true });
});
