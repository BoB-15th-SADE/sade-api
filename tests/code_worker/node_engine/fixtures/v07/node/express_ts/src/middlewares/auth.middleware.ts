import { NextFunction, Request, Response } from 'express';
import { verify } from 'jsonwebtoken';
import { HttpException } from '@exceptions/HttpException';

export const authMiddleware = async (req: Request, res: Response, next: NextFunction) => {
  const header = req.header('Authorization');
  const token = header ? header.split('Bearer ')[1] : null;
  if (!token) return next(new HttpException(401, 'Authentication token missing'));
  try {
    (req as any).user = verify(token, process.env.SECRET_KEY as string);
    next();
  } catch (error) {
    next(new HttpException(401, 'Wrong authentication token'));
  }
};

export const checkRole = (role: string) => (req: Request, res: Response, next: NextFunction) => {
  if ((req as any).user?.role !== role) return res.status(403).json({ message: 'Forbidden' });
  next();
};
