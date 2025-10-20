import { uuidv7, wshortId, shortId, longId, uuid } from "./uid";


type IDT = "uuid" | "uuidv7" | "short" | "wshort" | "long" | "uuid-without-dashes" | "uuidv7-without-dashes";


abstract class Entity<TProps> {
  public static generateId(type?: IDT): string {
    const tm: Record<IDT, () => string> = {
      uuid,
      uuidv7,
      wshort: wshortId,
      short: shortId,
      long: longId,
      "uuid-without-dashes": () => uuid().replace(/-/g, ""),
      "uuidv7-without-dashes": () => uuidv7().replace(/-/g, ""),
    };

    let c = tm[type ?? "uuidv7-without-dashes"];

    if(typeof c !== "function") {
      c = tm["uuidv7-without-dashes"];
    }

    return c();
  }

  protected readonly _props: TProps;
  private readonly _id: string;

  public constructor(
    _props: TProps,
    id?: string // eslint-disable-line comma-dangle
  ) {
    this._props = _props;
    this._id = id || Entity.generateId();
  }

  public get id(): string {
    return this._id.slice(0);
  }

  public equals(object?: Entity<TProps>): boolean {
    if(object === null || object === undefined) return false;

    if(this === object) return true;

    if(!(object instanceof Entity)) return false;

    return this._id === object._id;
  }
}


export abstract class RichObject<TValue, TProps extends object> {
  protected _$value: TValue | null;
  protected readonly _id: string;
  protected readonly _props: TProps;

  public constructor(id?: string) {
    this._$value = null;
    this._id = id ?? uuidv7();
  }

  public abstract getValue(): TValue | null;
  public abstract equals(o: RichObject<unknown, object> | TValue | null | undefined): boolean;
}


export default Entity;
