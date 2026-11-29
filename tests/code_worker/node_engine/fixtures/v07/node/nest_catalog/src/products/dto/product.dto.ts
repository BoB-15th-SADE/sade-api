import { ApiProperty } from '@nestjs/swagger';
import { Exclude } from 'class-transformer';

export class ProductDto {
  @ApiProperty({ format: 'uuid' })
  id: string;

  name: string;
  price: number;

  @Exclude()
  internalCode: string;

  createdAt: Date;
}

export class ReviewDto {
  rating: number;
  body: string;
}
