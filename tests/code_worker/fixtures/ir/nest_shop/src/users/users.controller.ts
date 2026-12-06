import { Body, Controller, Get, Param, Post, UseGuards } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
import axios from 'axios';
import { CreateUserDto } from './create-user.dto';

const BILLING_URL = process.env.BILLING_URL || 'http://localhost:8080';

@Controller('users')
export class UsersController {
  @UseGuards(AuthGuard('jwt'))
  @Get(':id')
  findOne(@Param('id') id: string) {
    return { id };
  }

  @Post()
  async create(@Body() dto: CreateUserDto) {
    await axios.post(`${BILLING_URL}/accounts`, { phone: dto.phone });
    return { ok: true };
  }
}
