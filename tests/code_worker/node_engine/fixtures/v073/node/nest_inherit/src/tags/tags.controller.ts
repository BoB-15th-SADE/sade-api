import { Controller, Get } from '@nestjs/common';
import { BaseCrudController, CrudService, PingBase, createCrudController, Timestamped } from '../common/base.controller';
import { ExternalBase } from 'some-shared-lib';
import { Tag } from './tag';
@Controller('tags')
export class TagsController extends BaseCrudController<Tag> {
  constructor(protected readonly service: CrudService<Tag>) { super(); }
  @Get('popular') popular(): Tag[] { return []; }
}
@Controller('x')
export class XController extends PingBase {
  hidden() { return { overridden: true }; }
  @Get('own') own() { return {}; }
}
@Controller('labels')
export class LabelsController extends createCrudController(Tag) {
  @Get('count') count() { return { n: 1 }; }
}
@Controller('clock')
export class ClockController extends Timestamped(PingBase) {}
@Controller('ext')
export class ExtController extends ExternalBase {
  @Get('mine') mine() { return {}; }
}
