import { Controller, Get, Version, VERSION_NEUTRAL } from '@nestjs/common';
import { Public } from './auth/public.decorator';

@Controller('health')
@Public()
export class HealthController {
  @Get()
  @Version(VERSION_NEUTRAL)
  check() {
    return { status: 'ok', checkedAt: new Date().toISOString() };
  }
}
