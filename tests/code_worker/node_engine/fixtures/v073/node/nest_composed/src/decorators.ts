import { applyDecorators, Get, Post, HttpCode, UseGuards, SetMetadata } from '@nestjs/common';
import { ApiOkResponse } from '@nestjs/swagger';
import { AuthGuard } from '@nestjs/passport';
export const GetList = (path = '') => applyDecorators(Get(path), ApiOkResponse({ description: 'list' }));
export function PostAction(path: string) { return applyDecorators(Post(path), HttpCode(202)); }
export function SecuredGet(path: string) { return applyDecorators(GetList(path), UseGuards(AuthGuard('jwt'))); }
export const Plain = () => SetMetadata('plain', true);
