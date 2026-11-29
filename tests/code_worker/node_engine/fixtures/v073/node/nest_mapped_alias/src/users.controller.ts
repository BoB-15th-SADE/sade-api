import { Body, Controller, Patch } from '@nestjs/common';
import { PatchUserDto } from './dto';
@Controller('users')
export class UsersController {
  @Patch() patch(@Body() dto: PatchUserDto) { return dto; }
}
