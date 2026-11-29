import { Controller, Get, Header, StreamableFile } from '@nestjs/common';
import { createReadStream } from 'fs';
@Controller('files')
export class FilesController {
  @Get('report')
  @Header('Content-Type', 'application/pdf')
  report(): StreamableFile { return new StreamableFile(createReadStream('x.pdf')); }
}
