import { Get, Post, Delete, Param, Body, Type } from '@nestjs/common';
export interface CrudService<T> { findAll(): Promise<T[]>; findOne(id: string): Promise<T>; }
export abstract class BaseCrudController<T> {
  protected abstract readonly service: CrudService<T>;
  @Get() findAll(): Promise<T[]> { return this.service.findAll(); }
  @Get(':id') findOne(@Param('id') id: string): Promise<T> { return this.service.findOne(id); }
  @Delete(':id') remove(@Param('id') id: string) { return { removed: id }; }
}
export class PingBase {
  @Get('ping') ping() { return { pong: true }; }
  @Get('hidden') hidden() { return { base: true }; }
}
export function createCrudController<T>(entity: Type<T>) {
  abstract class Ctrl { @Post() create(@Body() dto: any) { return dto; } }
  return Ctrl;
}
export function Timestamped<TBase extends new (...args: any[]) => {}>(Base: TBase) {
  return class extends Base { @Get('time') time() { return { now: 1 }; } };
}
