export type MaybePromise<T> = T | Promise<T>;

export type Dict<T> = {
  [key: string]: T;
};
