import { Controller, Param } from '@nestjs/common';
import { GetList, PostAction, SecuredGet, Plain } from './decorators';
@Controller('notes')
export class NotesController {
  @GetList('custom') customList() { return []; }
  @GetList() root() { return []; }
  @PostAction(':id/archive') archive(@Param('id') id: string) { return { archived: id }; }
  @SecuredGet('secret') secret() { return { s: 1 }; }
  @Plain() notARoute() { return 1; }
}
