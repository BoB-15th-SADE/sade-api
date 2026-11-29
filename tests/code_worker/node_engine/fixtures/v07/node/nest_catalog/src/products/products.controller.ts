import {
  Body, Controller, DefaultValuePipe, Delete, Get, Header, Headers, HttpCode, HttpStatus, Param, ParseIntPipe,
  ParseUUIDPipe, Patch, Post, Query, UploadedFile, UseGuards, UseInterceptors, Version, ConflictException,
} from '@nestjs/common';
import { FileInterceptor } from '@nestjs/platform-express';
import { ApiBearerAuth, ApiOkResponse, ApiOperation, ApiQuery, ApiResponse, ApiTags } from '@nestjs/swagger';
import { Observable } from 'rxjs';
import { ProductsService } from './products.service';
import { CreateProductDto } from './dto/create-product.dto';
import { UpdateProductDto } from './dto/update-product.dto';
import { ProductDto, ReviewDto } from './dto/product.dto';
import { ListProductsQuery } from './dto/list-products.query';
import { RolesGuard } from '../auth/roles.guard';
import { Roles } from '../auth/roles.decorator';
import { Role } from '../auth/role.enum';
import { Public } from '../auth/public.decorator';

@ApiTags('products')
@ApiBearerAuth()
@Controller('products')
export class ProductsController {
  constructor(private readonly productsService: ProductsService) {}

  @Get()
  @ApiOperation({ summary: 'List products', description: 'Paged list of products.' })
  @ApiOkResponse({ type: ProductDto, isArray: true, description: 'Products page' })
  findAll(@Query() query: ListProductsQuery): Promise<ProductDto[]> {
    return this.productsService.findAll();
  }

  /**
   * Fetch one product.
   * @param id numeric product id
   */
  @Get(':id')
  @ApiResponse({ status: 404, description: 'No such product' })
  findOne(@Param('id', ParseIntPipe) id: number) {
    return this.productsService.findOne(id);
  }

  @Post()
  @UseGuards(RolesGuard)
  @Roles(Role.Admin)
  create(@Body() dto: CreateProductDto) {
    if (dto.price > 1000000) throw new ConflictException('Price too high');
    return this.productsService.create(dto);
  }

  @Patch(':id')
  update(@Param('id', ParseUUIDPipe) id: string, @Body() dto: UpdateProductDto): Promise<ProductDto> {
    return null as any;
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  remove(@Param('id') id: string): Promise<void> {
    return Promise.resolve();
  }

  @Post(':id/image')
  @UseInterceptors(FileInterceptor('image'))
  uploadImage(@Param('id') id: string, @UploadedFile() file: Express.Multer.File) {
    return { size: file.size, id };
  }

  @Get(':id/reviews')
  @Version('2')
  @ApiQuery({ name: 'limit', description: 'Maximum number of reviews', required: false })
  reviews(
    @Param('id') id: string,
    @Query('limit', new DefaultValuePipe(10), ParseIntPipe) limit: number,
    @Headers('x-locale') locale?: string,
  ): Observable<ReviewDto[]> {
    return null as any;
  }

  @Get('export/csv')
  @Public()
  @Header('Content-Type', 'text/csv')
  exportCsv(): string {
    return 'id,name';
  }
}
