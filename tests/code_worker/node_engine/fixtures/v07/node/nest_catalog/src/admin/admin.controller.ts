import { Controller, Delete, ForbiddenException, Get, Param, ParseUUIDPipe, UseGuards } from '@nestjs/common';
import { RolesGuard } from '../auth/roles.guard';
import { Roles } from '../auth/roles.decorator';

@Controller('users')
@UseGuards(RolesGuard)
@Roles('admin')
export class AdminController {
  @Get()
  list(): { id: string; email: string }[] {
    return [];
  }

  @Delete(':id')
  ban(@Param('id', ParseUUIDPipe) id: string) {
    throw new ForbiddenException('Cannot ban yourself');
  }
}
